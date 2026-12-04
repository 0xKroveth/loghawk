"""Detection rules.

Each detector is fed parsed ``LogEntry`` objects in file order and, when asked,
emits aggregated ``Alert`` objects. Detection is correlation over normalised
fields — it never touches the host or the services the logs came from.
"""

from __future__ import annotations

import re
from collections import defaultdict
from datetime import datetime
from urllib.parse import unquote_plus

from .models import Alert, LogEntry


def _dt(ts: str) -> datetime | None:
    try:
        return datetime.fromisoformat(ts)
    except ValueError:
        return None


# Attack signatures matched against request paths (shared vocabulary with the
# wider Hawk toolset).
_WEB_SIGNATURES = [
    ("sql-injection", re.compile(r"(?i)(union\s+select|'\s*or\s*'?1'?\s*=\s*'?1|"
                                 r"\bor\s+1=1\b|sleep\(\d+\)|waitfor\s+delay|information_schema)")),
    ("xss", re.compile(r"(?i)(<script|onerror\s*=|onload\s*=|javascript:|<svg|alert\()")),
    ("path-traversal", re.compile(r"(\.\./|\.\.\\|/etc/passwd|%2e%2e%2f|/proc/self)")),
    ("command-injection", re.compile(r"(?i)(;\s*(id|whoami|uname|cat\s)|\|\s*(id|sh|bash)|"
                                     r"\$\(|`.+`)")),
    ("log4shell", re.compile(r"(?i)\$\{jndi:(ldap|rmi|dns)")),
]

_SCANNER_UA = re.compile(r"(?i)(sqlmap|nikto|nmap|masscan|dirb|gobuster|wpscan|"
                         r"acunetix|nessus|zgrab|nuclei|feroxbuster|ffuf|hydra)")

_SENSITIVE = re.compile(r"(?i)(^|/)(\.env|\.git(/|$)|\.aws|wp-login\.php|wp-admin|"
                        r"phpmyadmin|/admin(/|$)|\.ssh|id_rsa|config\.php|"
                        r"\.htpasswd|/actuator|/server-status|backup\.(zip|sql|tar))")


class Detector:
    name = "detector"

    def feed(self, e: LogEntry) -> None:  # pragma: no cover - interface
        ...

    def finalize(self) -> list[Alert]:  # pragma: no cover - interface
        return []


class SSHBruteForce(Detector):
    """Many failed SSH logins from one IP, and successes that follow them."""

    name = "ssh-bruteforce"

    def __init__(self, threshold: int = 5, window: int = 300) -> None:
        self.threshold = threshold
        self.window = window
        self._fail_times: dict[str, list[datetime]] = defaultdict(list)
        self._fail_n: dict[str, int] = defaultdict(int)
        self._users: dict[str, set[str]] = defaultdict(set)
        self._first: dict[str, str] = {}
        self._last: dict[str, str] = {}
        self._breach: list[tuple[str, str, str]] = []  # (ip, user, ts)

    def feed(self, e: LogEntry) -> None:
        if e.source != "ssh" or not e.src_ip:
            return
        ip = e.src_ip
        self._first.setdefault(ip, e.ts)
        self._last[ip] = e.ts
        if e.result in ("fail", "invalid-user"):
            self._fail_n[ip] += 1
            self._users[ip].add(e.user)
            dt = _dt(e.ts)
            if dt:
                self._fail_times[ip].append(dt)
        elif e.result == "success" and self._exceeded(ip):
            self._breach.append((ip, e.user, e.ts))

    def _exceeded(self, ip: str) -> bool:
        if self._fail_n[ip] < self.threshold:
            return False
        times = sorted(self._fail_times[ip])
        if len(times) < self.threshold:
            return True  # no usable timestamps, fall back to raw count
        # sliding window: any `threshold` fails within `window` seconds
        for i in range(len(times) - self.threshold + 1):
            span = (times[i + self.threshold - 1] - times[i]).total_seconds()
            if span <= self.window:
                return True
        return False

    def finalize(self) -> list[Alert]:
        alerts: list[Alert] = []
        for ip, n in self._fail_n.items():
            if self._exceeded(ip):
                users = sorted(self._users[ip])
                alerts.append(Alert(
                    rule=self.name, severity="high", src_ip=ip,
                    title=f"SSH brute-force from {ip}",
                    detail=f"{n} failed logins across {len(users)} user(s): "
                           f"{', '.join(users[:8])}"
                           + ("..." if len(users) > 8 else ""),
                    count=n, first_ts=self._first.get(ip, ""),
                    last_ts=self._last.get(ip, "")))
        for ip, user, ts in self._breach:
            alerts.append(Alert(
                rule="ssh-breach", severity="critical", src_ip=ip,
                title=f"Successful SSH login after brute-force from {ip}",
                detail=f"Accepted login as '{user}' from an IP that just "
                       f"brute-forced {self._fail_n[ip]} times — possible compromise.",
                count=1, first_ts=ts, last_ts=ts))
        return alerts


class WebScan(Detector):
    """One IP generating many 404s — directory / endpoint enumeration."""

    name = "web-scan"

    def __init__(self, threshold: int = 20) -> None:
        self.threshold = threshold
        self._404: dict[str, int] = defaultdict(int)
        self._first: dict[str, str] = {}
        self._last: dict[str, str] = {}

    def feed(self, e: LogEntry) -> None:
        if e.source != "web" or e.status != 404:
            return
        self._404[e.src_ip] += 1
        self._first.setdefault(e.src_ip, e.ts)
        self._last[e.src_ip] = e.ts

    def finalize(self) -> list[Alert]:
        return [Alert(
            rule=self.name, severity="medium", src_ip=ip,
            title=f"Endpoint enumeration from {ip}",
            detail=f"{n} requests returned 404 — likely directory/content "
                   f"discovery (dirbusting).",
            count=n, first_ts=self._first.get(ip, ""), last_ts=self._last.get(ip, ""))
            for ip, n in self._404.items() if n >= self.threshold]


class WebAttack(Detector):
    """Attack payloads (SQLi/XSS/traversal/etc.) in request paths."""

    name = "web-attack"

    def __init__(self) -> None:
        # (ip, tag) -> [count, first_ts, last_ts, sample_path]
        self._hits: dict[tuple[str, str], list] = {}

    def feed(self, e: LogEntry) -> None:
        if e.source != "web" or not e.path:
            return
        haystack = e.path + "\n" + unquote_plus(e.path)
        for tag, rx in _WEB_SIGNATURES:
            if rx.search(haystack):
                key = (e.src_ip, tag)
                rec = self._hits.get(key)
                if rec is None:
                    self._hits[key] = [1, e.ts, e.ts, e.path[:120]]
                else:
                    rec[0] += 1
                    rec[2] = e.ts

    def finalize(self) -> list[Alert]:
        alerts = []
        for (ip, tag), (n, first, last, sample) in self._hits.items():
            alerts.append(Alert(
                rule=self.name, severity="high", src_ip=ip,
                title=f"{tag} attempt from {ip}",
                detail=f"{n} request(s) matching {tag}. e.g. {sample}",
                count=n, first_ts=first, last_ts=last))
        return alerts


class ScannerUA(Detector):
    """Requests carrying a known security-scanner User-Agent."""

    name = "scanner-ua"

    def __init__(self) -> None:
        self._hits: dict[tuple[str, str], list] = {}

    def feed(self, e: LogEntry) -> None:
        if e.source != "web" or not e.user_agent:
            return
        m = _SCANNER_UA.search(e.user_agent)
        if m:
            tool = m.group(1).lower()
            key = (e.src_ip, tool)
            rec = self._hits.get(key)
            if rec is None:
                self._hits[key] = [1, e.ts, e.ts]
            else:
                rec[0] += 1
                rec[2] = e.ts

    def finalize(self) -> list[Alert]:
        return [Alert(
            rule=self.name, severity="medium", src_ip=ip,
            title=f"Scanner '{tool}' seen from {ip}",
            detail=f"{n} request(s) with a {tool} User-Agent.",
            count=n, first_ts=first, last_ts=last)
            for (ip, tool), (n, first, last) in self._hits.items()]


class SensitivePath(Detector):
    """Access attempts to sensitive files/paths (.env, .git, admin, ...)."""

    name = "sensitive-path"

    def __init__(self) -> None:
        self._hits: dict[str, list] = {}  # ip -> [count, first, last, hit200, sample]

    def feed(self, e: LogEntry) -> None:
        if e.source != "web" or not e.path:
            return
        if _SENSITIVE.search(e.path):
            rec = self._hits.get(e.src_ip)
            got = e.status in (200, 206, 301, 302)
            if rec is None:
                self._hits[e.src_ip] = [1, e.ts, e.ts, got, e.path[:120]]
            else:
                rec[0] += 1
                rec[2] = e.ts
                rec[3] = rec[3] or got
                if got:
                    rec[4] = e.path[:120]

    def finalize(self) -> list[Alert]:
        alerts = []
        for ip, (n, first, last, got, sample) in self._hits.items():
            sev = "high" if got else "low"
            note = " (at least one succeeded!)" if got else ""
            alerts.append(Alert(
                rule=self.name, severity=sev, src_ip=ip,
                title=f"Sensitive path probing from {ip}{note}",
                detail=f"{n} request(s) to sensitive paths. e.g. {sample}",
                count=n, first_ts=first, last_ts=last))
        return alerts


class ErrorSpike(Detector):
    """An unusual volume of server-side (5xx) errors."""

    name = "error-spike"

    def __init__(self, threshold: int = 25) -> None:
        self.threshold = threshold
        self._n = 0
        self._first = ""
        self._last = ""

    def feed(self, e: LogEntry) -> None:
        if e.source == "web" and 500 <= e.status < 600:
            self._n += 1
            if not self._first:
                self._first = e.ts
            self._last = e.ts

    def finalize(self) -> list[Alert]:
        if self._n < self.threshold:
            return []
        return [Alert(
            rule=self.name, severity="medium",
            title=f"Server error spike ({self._n} x 5xx)",
            detail=f"{self._n} server-side errors — possible outage or an attack "
                   f"causing failures.",
            count=self._n, first_ts=self._first, last_ts=self._last)]


def default_detectors(ssh_threshold: int = 5, scan_threshold: int = 20) -> list[Detector]:
    return [
        SSHBruteForce(threshold=ssh_threshold),
        WebScan(threshold=scan_threshold),
        WebAttack(),
        ScannerUA(),
        SensitivePath(),
        ErrorSpike(),
    ]


class Engine:
    """Runs a set of detectors over a stream of entries and collects alerts."""

    def __init__(self, detectors: list[Detector] | None = None) -> None:
        self.detectors = detectors if detectors is not None else default_detectors()

    def feed(self, entry: LogEntry) -> None:
        for d in self.detectors:
            d.feed(entry)

    def alerts(self) -> list[Alert]:
        out: list[Alert] = []
        for d in self.detectors:
            out.extend(d.finalize())
        out.sort(key=lambda a: a.sort_key(), reverse=True)
        return out
