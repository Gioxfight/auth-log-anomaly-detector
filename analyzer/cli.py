"""Interfaccia a riga di comando del tool."""
import sys
from pathlib import Path

import click

from analyzer.parser import parse_file
from analyzer.report import to_console, to_json, to_markdown
from analyzer.rules import RULES, run_rules


@click.group()
def main():
    """Auth log anomaly detector: trova anomalie negli auth.log Linux."""


@main.command()
@click.argument("logfile", type=click.Path(exists=True, dir_okay=False, path_type=Path))
@click.option("--rules", "-r", "rule_names", default=None,
              help=f"Regole da eseguire, separate da virgola. Disponibili: {', '.join(RULES)}")
@click.option("--year", type=int, default=None,
              help="Anno dei timestamp syslog (default: anno corrente).")
@click.option("--out", type=click.Path(dir_okay=False, path_type=Path), default=None,
              help="Scrive il report Markdown su questo file.")
@click.option("--json", "as_json", is_flag=True,
              help="Stampa gli alert in JSON invece della tabella.")
def scan(logfile, rule_names, year, out, as_json):
    """Analizza LOGFILE e segnala le anomalie."""
    df = parse_file(logfile, year=year)
    names = [n.strip() for n in rule_names.split(",")] if rule_names else None
    try:
        alerts = run_rules(df, names)
    except ValueError as exc:
        raise click.UsageError(str(exc))

    if as_json:
        click.echo(to_json(alerts))
    else:
        to_console(alerts)

    if out:
        out.write_text(to_markdown(alerts), encoding="utf-8")
        click.echo(f"Report scritto in {out}")

    if any(a.severity in ("high", "critical") for a in alerts):
        sys.exit(1)
