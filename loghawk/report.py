"""Terminal reporting with rich: a summary panel and a colour-coded alert table."""

from __future__ import annotations

from rich.console import Console
from rich.table import Table

ACCENT = "#a855f7"

_SEV_STYLE = {
    "critical": "bold white on red",
    "high": "bold red",
    "medium": "magenta",
    "low": "cyan",
    "info": "green",
}


def render_report(console: Console, summary: dict, store) -> None:
    stats = store.stats()
    alerts = store.alerts(limit=200)

    console.print(
        f"\n[{ACCENT}]Parsed[/] {summary['parsed']} lines "
        f"([dim]{summary['skipped']} unmatched[/]) · "
        f"[{ACCENT}]{stats['unique_ips']}[/] unique IPs · "
        f"[{ACCENT}]{stats['alerts_total']}[/] alerts\n")

    if not alerts:
        console.print("[green]  No suspicious activity detected.[/]\n")
        return

    table = Table(show_lines=False, header_style=f"bold {ACCENT}", expand=True)
    table.add_column("Sev", no_wrap=True)
    table.add_column("Rule", style="dim", no_wrap=True)
    table.add_column("Source IP", style="cyan", no_wrap=True)
    table.add_column("Finding")
    table.add_column("N", justify="right", no_wrap=True)

    for a in alerts:
        sev = a["severity"]
        table.add_row(
            f"[{_SEV_STYLE.get(sev, '')}] {sev.upper()} [/]",
            a["rule"], a["src_ip"] or "-",
            f"[bold]{a['title']}[/]\n[dim]{a['detail']}[/]",
            str(a["count"]))
    console.print(table)
    console.print()
