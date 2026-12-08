"""Typer + Rich CLI for analyzing `.eml` files for phishing headers and links."""

from __future__ import annotations

from pathlib import Path
from typing import Annotated

import typer
import uvicorn
from rich.console import Console
from rich.table import Table

from phishing_email_analyzer.services.analyzer import (
    analyze_eml,
    generate_sample_legit_eml,
    generate_sample_phishing_eml,
)
from phishing_email_analyzer.web import create_web_app

app = typer.Typer(
    name="phish-scan",
    help="Inspect email headers, SPF/DKIM/DMARC authentication, and phishing URLs.",
    no_args_is_help=True,
)
console = Console()


def _render_report(raw_bytes: bytes) -> int:
    report = analyze_eml(raw_bytes)
    color = (
        "red"
        if report.verdict == "phishing"
        else "yellow"
        if report.verdict == "suspicious"
        else "green"
    )
    console.print(
        f"[{color}]Verdict: {report.verdict.upper()}[/{color}] | "
        f"Risk Score: {report.risk_score}/100 | From: {report.from_address}"
    )
    console.print(
        f"Auth -> SPF: {report.auth.spf} | DKIM: {report.auth.dkim} | DMARC: {report.auth.dmarc}"
    )
    if report.indicators:
        table = Table(title="Risk Indicators")
        table.add_column("Category", style="cyan")
        table.add_column("Pts", justify="right")
        table.add_column("Description")
        for ind in report.indicators:
            table.add_row(ind.category, f"+{ind.points}", ind.description)
        console.print(table)
    return 2 if report.verdict == "phishing" else 0


@app.command()
def analyze(eml_file: Annotated[Path, typer.Argument(help="Path to `.eml` email file")]) -> None:
    """Analyze an `.eml` email file for spoofing, auth failures, and risky links."""
    code = _render_report(eml_file.read_bytes())
    if code:
        raise typer.Exit(code=code)


@app.command()
def demo(legit: Annotated[bool, typer.Option("--legit")] = False) -> None:
    """Run analyzer against built-in phishing or legitimate email samples."""
    sample = generate_sample_legit_eml() if legit else generate_sample_phishing_eml()
    _render_report(sample)


@app.command()
def serve(
    host: Annotated[str, typer.Option()] = "127.0.0.1",
    port: Annotated[int, typer.Option()] = 8000,
) -> None:
    """Launch the FastAPI phishing triage web dashboard."""
    uvicorn.run(create_web_app(), host=host, port=port)
