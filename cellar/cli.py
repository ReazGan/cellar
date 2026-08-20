"""cellar command-line entrypoint.

    cellar init                    create a new vault
    cellar add <name>              add/overwrite an entry
    cellar get <name>              print an entry's value to stdout
    cellar list                    show entry names + timestamps (never values)
    cellar rm <name>                remove an entry
    cellar rotate                  change the master password
"""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path

import click
from rich.console import Console
from rich.table import Table

from cellar.vault import (
    DEFAULT_VAULT_PATH,
    VaultExists,
    VaultNotFound,
    WrongPassword,
    create_vault,
    load_vault,
    save_entries,
)

console = Console()
err_console = Console(stderr=True)


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _vault_path_option():
    return click.option(
        "--vault-path",
        "vault_path",
        type=click.Path(path_type=Path),
        default=DEFAULT_VAULT_PATH,
        show_default=str(DEFAULT_VAULT_PATH),
        help="Path to the vault file.",
    )


@click.group()
@click.version_option(package_name="cellar")
def main() -> None:
    pass


@main.command()
@_vault_path_option()
@click.option("--force", is_flag=True, help="Overwrite an existing vault.")
def init(vault_path: Path, force: bool) -> None:
    """Create a new vault."""
    password = click.prompt("Master password", hide_input=True)
    confirm = click.prompt("Confirm master password", hide_input=True)
    if password != confirm:
        err_console.print("[bold red]error:[/] passwords do not match")
        raise SystemExit(1)
    if not password:
        err_console.print("[bold red]error:[/] password cannot be empty")
        raise SystemExit(1)

    try:
        create_vault(vault_path, password, force=force)
    except VaultExists as exc:
        err_console.print(f"[bold red]error:[/] {exc}")
        raise SystemExit(1)

    console.print(f"[green]vault created[/] at {vault_path}")


@main.command()
@click.argument("name")
@_vault_path_option()
def add(name: str, vault_path: Path) -> None:
    """Add or overwrite entry NAME."""
    password = click.prompt("Master password", hide_input=True)
    value = click.prompt("Value", hide_input=True)

    entries, salt, params = _open_vault(vault_path, password)

    now = _now()
    if name in entries:
        entries[name]["value"] = value
        entries[name]["updated_at"] = now
    else:
        entries[name] = {"value": value, "created_at": now, "updated_at": now}

    save_entries(vault_path, entries, password, salt, params)
    console.print(f"[green]saved[/] {name}")


@main.command()
@click.argument("name")
@_vault_path_option()
@click.option("--clip", is_flag=True, help="Copy the value to the clipboard instead of printing it.")
def get(name: str, vault_path: Path, clip: bool) -> None:
    """Print entry NAME's value to stdout."""
    password = click.prompt("Master password", hide_input=True)

    entries, _salt, _params = _open_vault(vault_path, password)

    if name not in entries:
        err_console.print(f"[bold red]error:[/] no entry named {name!r}")
        raise SystemExit(1)

    value = entries[name]["value"]

    if clip:
        try:
            import pyperclip

            pyperclip.copy(value)
            console.print(f"[green]copied[/] {name} to clipboard")
        except Exception as exc:  # pragma: no cover - environment dependent
            err_console.print(f"[yellow]warning:[/] clipboard unavailable ({exc}), printing instead")
            click.echo(value)
    else:
        click.echo(value)


@main.command(name="list")
@_vault_path_option()
def list_(vault_path: Path) -> None:
    """Show entry names and timestamps. Never prints values."""
    password = click.prompt("Master password", hide_input=True)

    entries, _salt, _params = _open_vault(vault_path, password)

    table = Table(title=f"cellar — {vault_path}", show_lines=False, header_style="bold")
    table.add_column("name")
    table.add_column("created")
    table.add_column("updated")

    for entry_name in sorted(entries):
        e = entries[entry_name]
        table.add_row(entry_name, e.get("created_at", ""), e.get("updated_at", ""))

    console.print(table)
    console.print(f"\n{len(entries)} entries\n")


@main.command()
@click.argument("name")
@_vault_path_option()
def rm(name: str, vault_path: Path) -> None:
    """Remove entry NAME."""
    password = click.prompt("Master password", hide_input=True)

    entries, salt, params = _open_vault(vault_path, password)

    if name not in entries:
        err_console.print(f"[bold red]error:[/] no entry named {name!r}")
        raise SystemExit(1)

    if not click.confirm(f"remove {name!r}?"):
        console.print("aborted")
        return

    del entries[name]
    save_entries(vault_path, entries, password, salt, params)
    console.print(f"[green]removed[/] {name}")


@main.command()
@_vault_path_option()
def rotate(vault_path: Path) -> None:
    """Change the master password. Re-encrypts every entry."""
    old_password = click.prompt("Current master password", hide_input=True)
    entries, _salt, _params = _open_vault(vault_path, old_password)

    new_password = click.prompt("New master password", hide_input=True)
    confirm = click.prompt("Confirm new master password", hide_input=True)
    if new_password != confirm:
        err_console.print("[bold red]error:[/] passwords do not match")
        raise SystemExit(1)
    if not new_password:
        err_console.print("[bold red]error:[/] password cannot be empty")
        raise SystemExit(1)

    import os

    from cellar.vault import SALT_LENGTH

    new_salt = os.urandom(SALT_LENGTH)
    save_entries(vault_path, entries, new_password, new_salt)
    console.print("[green]master password rotated[/]")


def _open_vault(vault_path: Path, password: str):
    try:
        return load_vault(vault_path, password)
    except VaultNotFound:
        err_console.print(f"[bold red]error:[/] no vault at {vault_path} — run [bold]cellar init[/] first")
        raise SystemExit(1)
    except WrongPassword as exc:
        err_console.print(f"[bold red]error:[/] {exc}")
        raise SystemExit(1)


if __name__ == "__main__":
    main()
