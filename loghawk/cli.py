"""Interactive entry point.

Run `loghawk` with paths and it analyses them, prints a colour-coded alert
report, and (optionally) serves a live dashboard / tails the files. With no
paths it asks what to analyse. Flags pre-answer any prompt for automation.
"""

from __future__ import annotations

import argparse
import json
import sys

from rich.console import Console

from . import __version__
from .analyzer import analyze_files, follow_files, resolve_paths, sniff_format
from .dashboard import Dashboard
from .detectors import Engine, default_detectors
from .report import render_report
from .store import AnalysisStore

console = Console()
ACCENT = "#a855f7"
BANNER = r"""
  _                _   _                _
 | |    ___   __ _| | | | __ ___      _| | __
 | |   / _ \ / _` | |_| |/ _` \ \ /\ / / |/ /
 | |__| (_) | (_| |  _  | (_| |\ V  V /|   <
 |_____\___/ \__, |_| |_|\__,_| \_/\_/ |_|\_\
             |___/   log analyzer · mini-SIEM
"""

DEFAULT_LOGS = ["/var/log/auth.log", "/var/log/nginx/access.log"]


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="loghawk",
        description="Interactive defensive log analyzer / mini-SIEM.")
    p.add_argument("paths", nargs="*", help="Log files to analyse.")
    p.add_argument("--format", choices=["auto", "ssh", "web"], default="auto",
                   help="Log format (default: auto-detect).")
    p.add_argument("--db", default=":memory:",
                   help="SQLite path to persist results (default: in-memory).")
    p.add_argument("--dashboard", action="store_true",
                   help="Serve the live web dashboard after analysis.")
    p.add_argument("--dashboard-port", type=int, default=8089,
                   help="Dashboard port (default: 8089).")
    p.add_argument("--follow", action="store_true",
                   help="Tail the files and keep detecting live (implies dashboard).")
    p.add_argument("--ssh-threshold", type=int, default=5,
                   help="Failed SSH logins per IP before brute-force alert (default: 5).")
    p.add_argument("--scan-threshold", type=int, default=20,
                   help="404s per IP before enumeration alert (default: 20).")
    p.add_argument("--json", action="store_true",
                   help="Print alerts as JSON instead of a table.")
    p.add_argument("--yes", action="store_true",
                   help="Accept defaults without prompting (automation).")
    p.add_argument("--version", action="version", version=f"LogHawk {__version__}")
    return p


def ask_paths(auto: bool) -> list[str]:
    if auto:
        return DEFAULT_LOGS
    ans = console.input(
        f"Log files to analyse [dim](space/comma separated; "
        f"blank = {', '.join(DEFAULT_LOGS)})[/]: ").strip()
    if not ans:
        return DEFAULT_LOGS
    return [p for p in ans.replace(",", " ").split() if p]


def ask_dashboard(auto: bool) -> bool:
    if auto:
        return False
    ans = console.input("Serve the live dashboard afterwards? [dim](y/N)[/] ").strip().lower()
    return ans in ("y", "yes")


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    auto = args.yes
    global console
    if args.json:
        # Keep stdout clean for the JSON; decorations go to stderr.
        console = Console(stderr=True)
    console.print(f"[bold {ACCENT}]{BANNER}[/]")
    console.print(f"[{ACCENT}]  LogHawk · log analyzer + mini-SIEM · by 0xKroveth[/]")
    console.print("[dim]  https://github.com/0xKroveth[/]\n")

    raw_paths = args.paths or ask_paths(auto)
    try:
        paths = resolve_paths(raw_paths)
    except (FileNotFoundError, ValueError) as e:
        console.print(f"[red]  Cannot read input: {e}[/]")
        return 2
    except (EOFError, KeyboardInterrupt):
        console.print("\n[dim]Aborted.[/]")
        return 1

    fmt = args.format
    if fmt == "auto":
        # Auto parses each line against every parser, so mixed files (SSH + web
        # in one run) work. The sniff is shown only as a hint.
        detected = sniff_format(paths)
        hint = detected if detected != "auto" else "mixed/unknown"
        console.print(f"[dim]  Format: auto (lines look mostly like: {hint})[/]")

    store = AnalysisStore(args.db)
    engine = Engine(default_detectors(args.ssh_threshold, args.scan_threshold))

    console.print(f"[{ACCENT}]  Analysing {len(paths)} file(s)...[/]")
    try:
        summary = analyze_files(paths, store, fmt, engine)
    except OSError as e:
        console.print(f"[red]  {e}[/]")
        store.close()
        return 2

    if args.json:
        print(json.dumps(store.alerts(limit=1000), indent=2))
    else:
        render_report(console, summary, store)

    serve = args.dashboard or args.follow or (not args.json and ask_dashboard(auto))
    if not serve:
        store.close()
        return 0

    dash = Dashboard(store, "127.0.0.1", args.dashboard_port)
    dash.start()
    url = f"http://127.0.0.1:{dash.port}"
    console.print(f"[{ACCENT}]  dashboard[/] {url}")

    try:
        if args.follow:
            console.print(f"[{ACCENT}]  following[/] {len(paths)} file(s) "
                          "— live detection on. [dim]Ctrl-C to stop.[/]\n")
            follow_files(paths, store, fmt, engine)
        else:
            console.print("[dim]  Serving dashboard. Ctrl-C to stop.[/]\n")
            import threading
            threading.Event().wait()
    except (EOFError, KeyboardInterrupt):
        pass
    finally:
        console.print("\n[dim]Shutting down...[/]")
        dash.stop()
        store.close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
