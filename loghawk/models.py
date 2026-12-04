"""Normalised data models shared across parsers, detectors and the store.

LogHawk only ever *reads* log lines. It never executes, interprets or acts on
anything it finds in a log; parsing and classification are pure pattern work
for reporting.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


@dataclass
class LogEntry:
    """One parsed log line, normalised across sources.

    Not every field is meaningful for every source: a web access line fills
    ``method``/``path``/``status``/``user_agent``; an SSH auth line fills
    ``user``/``result``. ``src_ip`` and ``ts`` are the common spine.
    """

    source: str                  # "ssh", "web", "syslog", ...
    ts: str                      # ISO-8601 timestamp (best effort)
    src_ip: str = ""
    raw: str = ""                # original line (truncated by the parser)
    # web fields
    method: str = ""
    path: str = ""
    status: int = 0
    bytes: int = 0
    user_agent: str = ""
    # auth fields
    user: str = ""
    result: str = ""             # "fail", "success", "invalid-user", ...


# Severity ordering used for sorting and dashboard colouring.
SEVERITY_ORDER = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}


@dataclass
class Alert:
    """A finding raised by a detector."""

    rule: str                    # e.g. "ssh-bruteforce"
    severity: str                # critical|high|medium|low|info
    title: str                   # short human summary
    src_ip: str = ""
    detail: str = ""             # longer context
    count: int = 1               # how many entries backed this alert
    first_ts: str = ""
    last_ts: str = ""
    ts: str = field(default_factory=_now_iso)

    def sort_key(self) -> tuple[int, int]:
        return (SEVERITY_ORDER.get(self.severity, 0), self.count)
