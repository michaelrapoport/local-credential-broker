"""Typer CLI for managing and running local-credential-broker."""

from __future__ import annotations

from pathlib import Path
from typing import Literal, Optional

import httpx
import typer
import uvicorn
from pydantic import ValidationError
from rich.console import Console
from rich.table import Table

from broker.config import (
    DEFAULT_CLOUD_PLATFORM_SCOPE,
    LOOPBACK_HOSTS,
    BrokerConfig,
    ListenConfig,
    ProfileConfig,
    generate_client_token,
    hash_token,
    load_config,
    save_config,
)
from broker.server import create_app

app = typer.Typer(
    name="lcb",
    help="Local Credential Broker — loopback GCP token vender & auth-injecting proxy.",
    no_args_is_help=True,
)
console = Console()


def _format_host_for_url(host: str) -> str:
    return f"[{host}]" if ":" in host else host


def _load_or_exit(config_path: Path) -> BrokerConfig:
    if not config_path.exists():
        console.print(f"[red]Config file not found:[/red] {config_path}")
        raise typer.Exit(code=1)
    try:
        return load_config(config_path)
    except (OSError, ValueError, ValidationError) as exc:
        console.print(f"[red]Invalid config:[/red] {exc}")
        raise typer.Exit(code=1)


@app.command("init-config")
def init_config(
    config: Path = typer.Option(
        Path("broker.yaml"), "--config", "-c", help="Path to config file."
    ),
    host: str = typer.Option(
        "127.0.0.1", "--host", help="Loopback bind host (127.0.0.1 or ::1)."
    ),
    port: int = typer.Option(8787, "--port", help="Loopback bind port."),
    force: bool = typer.Option(
        False, "--force", help="Overwrite existing config file if present."
    ),
) -> None:
    """Write a starter broker configuration file with 0600 permissions."""
    if config.exists() and not force:
        console.print(
            f"[red]Config already exists:[/red] {config} (use --force to overwrite)"
        )
        raise typer.Exit(code=1)

    try:
        cfg = BrokerConfig(listen=ListenConfig(host=host, port=port))
    except ValidationError as exc:
        console.print(f"[red]Invalid configuration:[/red] {exc}")
        raise typer.Exit(code=1)

    save_config(cfg, config)
    console.print(f"[green]Initialized broker config at[/green] {config}")


@app.command("add-profile")
def add_profile(
    name: str = typer.Argument(..., help="Unique profile name."),
    config: Path = typer.Option(
        Path("broker.yaml"), "--config", "-c", help="Path to config file."
    ),
    sa: Optional[str] = typer.Option(
        None, "--sa", help="Target GCP Service Account email for impersonation."
    ),
    mode: Literal["vend", "proxy", "both"] = typer.Option(
        "both", "--mode", help="Allowed broker mode (vend, proxy, both)."
    ),
    scope: list[str] = typer.Option(
        [DEFAULT_CLOUD_PLATFORM_SCOPE],
        "--scope",
        help="Allowed OAuth scope (repeatable).",
    ),
    max_ttl: int = typer.Option(
        900, "--max-ttl", help="Maximum vended token TTL in seconds (60-3600)."
    ),
    rpm: int = typer.Option(
        30, "--rpm", help="Maximum requests per minute for this profile."
    ),
    model: list[str] = typer.Option(
        [],
        "--model",
        help="Allowed Vertex/Gemini model name (repeatable; empty allows all).",
    ),
    max_request_bytes: Optional[int] = typer.Option(
        None, "--max-request-bytes", help="Optional proxy request body size cap."
    ),
) -> None:
    """Create a client profile, store its SHA-256 token hash, and print the token once."""
    cfg = _load_or_exit(config)
    if name in cfg.profiles:
        console.print(f"[red]Profile already exists:[/red] {name}")
        raise typer.Exit(code=1)

    raw_token = generate_client_token()
    try:
        profile = ProfileConfig(
            token_sha256=hash_token(raw_token),
            enabled=True,
            mode=mode,
            target_service_account=sa,
            allowed_scopes=scope,
            max_ttl_seconds=max_ttl,
            rate_limit_rpm=rpm,
            allowed_vertex_models=model,
            max_request_bytes=max_request_bytes,
        )
    except ValidationError as exc:
        console.print(f"[red]Invalid profile settings:[/red] {exc}")
        raise typer.Exit(code=1)

    cfg.profiles[name] = profile
    save_config(cfg, config)

    console.print(f"[green]Added profile[/green] '{name}' to {config}")
    console.print(
        "[yellow]Client capability token (shown once — store securely):[/yellow]"
    )
    console.print(raw_token)


@app.command("revoke-profile")
def revoke_profile(
    name: str = typer.Argument(..., help="Profile name to revoke."),
    config: Path = typer.Option(
        Path("broker.yaml"), "--config", "-c", help="Path to config file."
    ),
    no_notify: bool = typer.Option(
        False,
        "--no-notify",
        help="Only update config without calling running daemon /v1/admin/kill.",
    ),
) -> None:
    """Disable a profile in config and evict cached tokens on the running daemon."""
    cfg = _load_or_exit(config)
    profile = cfg.profiles.get(name)
    if profile is None:
        console.print(f"[red]Profile not found:[/red] {name}")
        raise typer.Exit(code=1)

    profile.enabled = False
    save_config(cfg, config)
    console.print(f"[green]Disabled profile[/green] '{name}' in {config}")

    if not no_notify:
        url = (
            f"http://{_format_host_for_url(cfg.listen.host)}:{cfg.listen.port}"
            f"/v1/admin/kill/{name}"
        )
        try:
            resp = httpx.post(url, timeout=2.0)
            if resp.status_code == 200:
                console.print(
                    f"[green]Notified running daemon; cache evicted for '{name}'.[/green]"
                )
            else:
                console.print(
                    f"[yellow]Daemon returned status {resp.status_code}; "
                    f"restart daemon if needed.[/yellow]"
                )
        except httpx.HTTPError:
            console.print(
                "[yellow]Daemon not reachable on loopback; "
                "changes will take effect on next serve.[/yellow]"
            )


@app.command("status")
def status(
    config: Path = typer.Option(
        Path("broker.yaml"), "--config", "-c", help="Path to config file."
    ),
) -> None:
    """Display configured broker settings, profile status, and daemon health."""
    cfg = _load_or_exit(config)

    daemon_state = "unreachable"
    health_url = (
        f"http://{_format_host_for_url(cfg.listen.host)}:{cfg.listen.port}/healthz"
    )
    try:
        resp = httpx.get(health_url, timeout=1.5)
        if resp.status_code == 200:
            daemon_state = "running"
        else:
            daemon_state = f"error ({resp.status_code})"
    except httpx.HTTPError:
        daemon_state = "stopped / unreachable"

    console.print(
        f"Listen: [bold]{cfg.listen.host}:{cfg.listen.port}[/bold] | "
        f"Daemon: [bold]{daemon_state}[/bold] | "
        f"Primary Auth: [bold]{cfg.primary_auth.mode}[/bold]"
    )

    table = Table(title="Configured Profiles")
    table.add_column("Profile")
    table.add_column("Enabled")
    table.add_column("Mode")
    table.add_column("Target Service Account")
    table.add_column("Max TTL")
    table.add_column("RPM")
    table.add_column("Allowed Models")

    for name, prof in cfg.profiles.items():
        table.add_row(
            name,
            "yes" if prof.enabled else "no",
            prof.mode,
            prof.target_service_account or "-",
            f"{prof.max_ttl_seconds}s",
            str(prof.rate_limit_rpm),
            ", ".join(prof.allowed_vertex_models) or "*",
        )

    console.print(table)


@app.command("serve")
def serve(
    config: Path = typer.Option(
        Path("broker.yaml"), "--config", "-c", help="Path to config file."
    ),
) -> None:
    """Start the FastAPI broker daemon strictly on the configured loopback host."""
    cfg = _load_or_exit(config)
    if cfg.listen.host not in LOOPBACK_HOSTS:
        console.print(
            f"[red]Refusing to bind to non-loopback host:[/red] {cfg.listen.host}"
        )
        raise typer.Exit(code=1)

    fastapi_app = create_app(cfg, config_path=config)
    uvicorn.run(fastapi_app, host=cfg.listen.host, port=cfg.listen.port)


if __name__ == "__main__":
    app()
