"""Output degli alert: tabella a console (rich), JSON, Markdown."""
import json
from dataclasses import asdict

from rich.console import Console
from rich.table import Table

from analyzer.models import Alert

SEVERITY_STYLE = {
    "low": "dim",
    "medium": "yellow",
    "high": "red",
    "critical": "bold white on red",
}


def to_console(alerts: list[Alert]) -> None:
    console = Console()
    if not alerts:
        console.print("[green]Nessuna anomalia rilevata.[/green]")
        return
    table = Table(title=f"Anomalie rilevate: {len(alerts)}")
    table.add_column("Quando", no_wrap=True)
    table.add_column("Severity")
    table.add_column("Regola")
    table.add_column("Utente")
    table.add_column("IP")
    table.add_column("Dettaglio", overflow="fold")
    for a in alerts:
        style = SEVERITY_STYLE.get(a.severity, "")
        table.add_row(
            f"{a.ts:%Y-%m-%d %H:%M:%S}",
            f"[{style}]{a.severity.upper()}[/{style}]",
            a.rule,
            a.user or "-",
            a.ip or "-",
            a.detail,
        )
    console.print(table)


def to_json(alerts: list[Alert]) -> str:
    return json.dumps([asdict(a) for a in alerts], default=str, indent=2)


def to_markdown(alerts: list[Alert]) -> str:
    lines = [
        "# Report anomalie auth.log",
        "",
        f"Alert totali: **{len(alerts)}**",
        "",
        "| Quando | Severity | Regola | Utente | IP | Dettaglio |",
        "|---|---|---|---|---|---|",
    ]
    for a in alerts:
        lines.append(
            f"| {a.ts:%Y-%m-%d %H:%M:%S} | {a.severity.upper()} | {a.rule} "
            f"| {a.user or '-'} | {a.ip or '-'} | {a.detail} |"
        )
    return "\n".join(lines) + "\n"
