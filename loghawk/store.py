"""Thread-safe SQLite store for parsed entries and raised alerts.

Shared between the analyzer (writer) and the dashboard (reader), serialised by a
single lock, mirroring the pattern used across the Hawk toolset.
"""

from __future__ import annotations

import sqlite3
import threading

from .models import Alert, LogEntry


class AnalysisStore:
    def __init__(self, path: str = ":memory:") -> None:
        self.path = path
        self._lock = threading.Lock()
        self._conn = sqlite3.connect(path, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._init_schema()

    def _init_schema(self) -> None:
        with self._lock:
            c = self._conn
            c.execute("""
                CREATE TABLE IF NOT EXISTS entries (
                    id      INTEGER PRIMARY KEY AUTOINCREMENT,
                    ts      TEXT, source TEXT, src_ip TEXT,
                    method  TEXT, path TEXT, status INTEGER,
                    user    TEXT, result TEXT, user_agent TEXT, raw TEXT
                )""")
            c.execute("""
                CREATE TABLE IF NOT EXISTS alerts (
                    id       INTEGER PRIMARY KEY AUTOINCREMENT,
                    ts       TEXT, rule TEXT, severity TEXT, title TEXT,
                    src_ip   TEXT, detail TEXT, count INTEGER,
                    first_ts TEXT, last_ts TEXT
                )""")
            c.execute("CREATE INDEX IF NOT EXISTS ix_entries_ip ON entries(src_ip)")
            c.commit()

    # --- writes -----------------------------------------------------------
    def record_entry(self, e: LogEntry) -> None:
        with self._lock:
            self._conn.execute(
                "INSERT INTO entries (ts, source, src_ip, method, path, status, "
                "user, result, user_agent, raw) VALUES (?,?,?,?,?,?,?,?,?,?)",
                (e.ts, e.source, e.src_ip, e.method, e.path, e.status,
                 e.user, e.result, e.user_agent, e.raw))

    def record_entries(self, entries: list[LogEntry]) -> None:
        with self._lock:
            self._conn.executemany(
                "INSERT INTO entries (ts, source, src_ip, method, path, status, "
                "user, result, user_agent, raw) VALUES (?,?,?,?,?,?,?,?,?,?)",
                [(e.ts, e.source, e.src_ip, e.method, e.path, e.status,
                  e.user, e.result, e.user_agent, e.raw) for e in entries])
            self._conn.commit()

    def replace_alerts(self, alerts: list[Alert]) -> None:
        """Replace all alerts atomically (used after each re-evaluation)."""
        with self._lock:
            self._conn.execute("DELETE FROM alerts")
            self._conn.executemany(
                "INSERT INTO alerts (ts, rule, severity, title, src_ip, detail, "
                "count, first_ts, last_ts) VALUES (?,?,?,?,?,?,?,?,?)",
                [(a.ts, a.rule, a.severity, a.title, a.src_ip, a.detail,
                  a.count, a.first_ts, a.last_ts) for a in alerts])
            self._conn.commit()

    def commit(self) -> None:
        with self._lock:
            self._conn.commit()

    # --- reads ------------------------------------------------------------
    def alerts(self, limit: int = 200) -> list[dict]:
        order = ("CASE severity WHEN 'critical' THEN 4 WHEN 'high' THEN 3 "
                 "WHEN 'medium' THEN 2 WHEN 'low' THEN 1 ELSE 0 END DESC, count DESC")
        with self._lock:
            rows = self._conn.execute(
                f"SELECT * FROM alerts ORDER BY {order} LIMIT ?", (limit,)).fetchall()
        return [dict(r) for r in rows]

    def recent_entries(self, limit: int = 50) -> list[dict]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM entries ORDER BY id DESC LIMIT ?", (limit,)).fetchall()
        return [dict(r) for r in rows]

    def stats(self) -> dict:
        with self._lock:
            c = self._conn
            total = c.execute("SELECT COUNT(*) FROM entries").fetchone()[0]
            unique_ips = c.execute(
                "SELECT COUNT(DISTINCT src_ip) FROM entries WHERE src_ip != ''"
            ).fetchone()[0]
            by_source = {r["source"]: r["n"] for r in c.execute(
                "SELECT source, COUNT(*) n FROM entries GROUP BY source").fetchall()}
            by_status = {str(r["status"]): r["n"] for r in c.execute(
                "SELECT status, COUNT(*) n FROM entries "
                "WHERE source='web' GROUP BY status ORDER BY n DESC").fetchall()}
            top_ips = [dict(r) for r in c.execute(
                "SELECT src_ip, COUNT(*) n FROM entries WHERE src_ip != '' "
                "GROUP BY src_ip ORDER BY n DESC LIMIT 10").fetchall()]
            by_sev = {r["severity"]: r["n"] for r in c.execute(
                "SELECT severity, COUNT(*) n FROM alerts GROUP BY severity").fetchall()}
            by_rule = {r["rule"]: r["n"] for r in c.execute(
                "SELECT rule, COUNT(*) n FROM alerts GROUP BY rule "
                "ORDER BY n DESC").fetchall()}
            alert_total = c.execute("SELECT COUNT(*) FROM alerts").fetchone()[0]
        return {
            "total": total,
            "unique_ips": unique_ips,
            "by_source": by_source,
            "by_status": by_status,
            "top_ips": top_ips,
            "alerts_total": alert_total,
            "by_severity": by_sev,
            "by_rule": by_rule,
        }

    def close(self) -> None:
        with self._lock:
            self._conn.close()
