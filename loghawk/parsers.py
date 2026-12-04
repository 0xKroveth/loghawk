"""Log line parsers.

Each parser turns a raw line into a ``LogEntry`` or returns ``None`` if the line
doesn't match. ``detect_format`` sniffs a sample of lines to pick a parser so the
CLI can auto-detect auth vs. web logs.
"""

from __future__ import annotations

import re
from datetime import datetime, timezone

from .models import LogEntry

_MAX_RAW = 500  # cap stored raw line length

# --- SSH / auth.log --------------------------------------------------------
# Syslog prefix: "Dec  2 13:25:01 host sshd[1234]: <message>"
_SYSLOG_TS = re.compile(r"^(?P<mon>[A-Z][a-z]{2})\s+(?P<day>\d{1,2})\s+"
                        r"(?P<time>\d{2}:\d{2}:\d{2})\s")

_SSH_FAIL = re.compile(r"Failed password for (?:invalid user )?(?P<user>\S+) "
                       r"from (?P<ip>\d{1,3}(?:\.\d{1,3}){3}|[0-9a-fA-F:]+)")
_SSH_OK = re.compile(r"Accepted (?:password|publickey) for (?P<user>\S+) "
                     r"from (?P<ip>\d{1,3}(?:\.\d{1,3}){3}|[0-9a-fA-F:]+)")
_SSH_INVALID = re.compile(r"Invalid user (?P<user>\S+) "
                          r"from (?P<ip>\d{1,3}(?:\.\d{1,3}){3}|[0-9a-fA-F:]+)")

_MONTHS = {m: i for i, m in enumerate(
    ["Jan", "Feb", "Mar", "Apr", "May", "Jun",
     "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"], start=1)}


def _syslog_ts(line: str) -> str:
    """Parse a syslog timestamp (no year) -> ISO, assuming the current year."""
    m = _SYSLOG_TS.match(line)
    if not m:
        return datetime.now(timezone.utc).isoformat()
    now = datetime.now(timezone.utc)
    month = _MONTHS.get(m.group("mon"), now.month)
    h, mi, s = (int(x) for x in m.group("time").split(":"))
    year = now.year
    # If the parsed month is in the future, the log is probably from last year.
    if month > now.month + 1:
        year -= 1
    try:
        return datetime(year, month, int(m.group("day")), h, mi, s,
                        tzinfo=timezone.utc).isoformat()
    except ValueError:
        return now.isoformat()


def parse_ssh(line: str) -> LogEntry | None:
    if "sshd" not in line and "Failed password" not in line \
            and "Accepted " not in line and "Invalid user" not in line:
        return None
    for rx, result in ((_SSH_FAIL, "fail"), (_SSH_OK, "success"),
                       (_SSH_INVALID, "invalid-user")):
        m = rx.search(line)
        if m:
            return LogEntry(
                source="ssh", ts=_syslog_ts(line), src_ip=m.group("ip"),
                user=m.group("user"), result=result, raw=line[:_MAX_RAW].rstrip())
    return None


# --- web access logs (nginx / apache "combined") ---------------------------
# 1.2.3.4 - - [02/Dec/2026:13:25:01 +0000] "GET /x HTTP/1.1" 404 123 "ref" "UA"
_WEB = re.compile(
    r'^(?P<ip>\S+)\s+\S+\s+\S+\s+\[(?P<ts>[^\]]+)\]\s+'
    r'"(?P<method>[A-Z]+)\s+(?P<path>\S+)[^"]*"\s+'
    r'(?P<status>\d{3})\s+(?P<bytes>\d+|-)'
    r'(?:\s+"[^"]*"\s+"(?P<ua>[^"]*)")?')

_WEB_TS = "%d/%b/%Y:%H:%M:%S %z"


def _web_ts(raw: str) -> str:
    try:
        return datetime.strptime(raw.strip(), _WEB_TS).astimezone(
            timezone.utc).isoformat()
    except ValueError:
        return datetime.now(timezone.utc).isoformat()


def parse_web(line: str) -> LogEntry | None:
    m = _WEB.match(line)
    if not m:
        return None
    return LogEntry(
        source="web", ts=_web_ts(m.group("ts")), src_ip=m.group("ip"),
        method=m.group("method"), path=m.group("path"),
        status=int(m.group("status")),
        bytes=0 if m.group("bytes") == "-" else int(m.group("bytes")),
        user_agent=m.group("ua") or "", raw=line[:_MAX_RAW].rstrip())


PARSERS = {"ssh": parse_ssh, "web": parse_web}


def detect_format(sample: list[str]) -> str:
    """Guess the log format from a sample of lines. Returns 'web', 'ssh' or 'auto'."""
    web = ssh = 0
    for line in sample:
        if not line.strip():
            continue
        if parse_web(line):
            web += 1
        elif parse_ssh(line):
            ssh += 1
    if web == 0 and ssh == 0:
        return "auto"
    return "web" if web >= ssh else "ssh"


def parse_line(line: str, fmt: str = "auto") -> LogEntry | None:
    """Parse a single line with the given format, or try all when 'auto'."""
    if fmt in PARSERS:
        return PARSERS[fmt](line)
    for parser in PARSERS.values():
        entry = parser(line)
        if entry:
            return entry
    return None
