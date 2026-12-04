"""Tests for LogHawk parsers, detectors and the end-to-end analysis."""

from __future__ import annotations

from loghawk.analyzer import analyze_files
from loghawk.detectors import (Engine, SSHBruteForce, WebAttack, WebScan,
                               ScannerUA, SensitivePath, default_detectors)
from loghawk.parsers import detect_format, parse_line, parse_ssh, parse_web
from loghawk.store import AnalysisStore


# --- parsers ---------------------------------------------------------------
def test_parse_ssh_failed():
    line = "Dec  2 13:25:01 host sshd[1234]: Failed password for root from 1.2.3.4 port 55000 ssh2"
    e = parse_ssh(line)
    assert e and e.source == "ssh"
    assert e.src_ip == "1.2.3.4"
    assert e.user == "root"
    assert e.result == "fail"


def test_parse_ssh_invalid_and_accepted():
    inv = parse_ssh("Dec  2 13:25:02 h sshd[1]: Invalid user admin from 9.9.9.9")
    assert inv.result == "invalid-user" and inv.user == "admin"
    ok = parse_ssh("Dec  2 13:25:03 h sshd[1]: Accepted password for alice from 10.0.0.5 port 2 ssh2")
    assert ok.result == "success" and ok.user == "alice"


def test_parse_web_combined():
    line = ('1.2.3.4 - - [02/Dec/2026:13:25:01 +0000] "GET /admin HTTP/1.1" '
            '404 123 "-" "Mozilla/5.0"')
    e = parse_web(line)
    assert e and e.source == "web"
    assert e.src_ip == "1.2.3.4"
    assert e.method == "GET" and e.path == "/admin"
    assert e.status == 404
    assert e.user_agent == "Mozilla/5.0"


def test_parse_web_rejects_junk():
    assert parse_web("this is not a log line") is None


def test_detect_format():
    web = ['1.2.3.4 - - [02/Dec/2026:13:25:01 +0000] "GET / HTTP/1.1" 200 1 "-" "UA"']
    ssh = ["Dec  2 13:25:01 h sshd[1]: Failed password for root from 1.2.3.4 port 1 ssh2"]
    assert detect_format(web) == "web"
    assert detect_format(ssh) == "ssh"
    assert detect_format(["nothing here"]) == "auto"


# --- detectors -------------------------------------------------------------
def _ssh_fail(ip, user="root"):
    return parse_ssh(f"Dec  2 13:25:01 h sshd[1]: Failed password for {user} from {ip} port 1 ssh2")


def test_ssh_bruteforce_fires_over_threshold():
    d = SSHBruteForce(threshold=5, window=3600)
    for _ in range(6):
        d.feed(_ssh_fail("5.5.5.5"))
    alerts = d.finalize()
    assert any(a.rule == "ssh-bruteforce" and a.src_ip == "5.5.5.5" for a in alerts)


def test_ssh_bruteforce_quiet_under_threshold():
    d = SSHBruteForce(threshold=5)
    for _ in range(3):
        d.feed(_ssh_fail("6.6.6.6"))
    assert d.finalize() == []


def test_ssh_breach_after_bruteforce():
    d = SSHBruteForce(threshold=3, window=3600)
    for _ in range(4):
        d.feed(_ssh_fail("7.7.7.7"))
    d.feed(parse_ssh("Dec  2 13:30:00 h sshd[1]: Accepted password for root from 7.7.7.7 port 1 ssh2"))
    sev = {a.rule: a.severity for a in d.finalize()}
    assert sev.get("ssh-breach") == "critical"


def _web(ip, path, status=404, ua="Mozilla/5.0"):
    line = (f'{ip} - - [02/Dec/2026:13:25:01 +0000] "GET {path} HTTP/1.1" '
            f'{status} 1 "-" "{ua}"')
    return parse_web(line)


def test_web_scan_detects_enumeration():
    d = WebScan(threshold=10)
    for i in range(12):
        d.feed(_web("8.8.8.8", f"/x{i}", status=404))
    alerts = d.finalize()
    assert alerts and alerts[0].rule == "web-scan"


def test_web_attack_sqli_and_traversal():
    d = WebAttack()
    d.feed(_web("9.9.9.9", "/items?id=1%20UNION%20SELECT%20password%20FROM%20users", status=200))
    d.feed(_web("9.9.9.9", "/..%2f..%2fetc/passwd", status=200))
    rules = {a.title.split()[0] for a in d.finalize()}
    assert "sql-injection" in rules
    assert "path-traversal" in rules


def test_scanner_ua_detected():
    d = ScannerUA()
    d.feed(_web("1.1.1.1", "/", status=200, ua="sqlmap/1.7"))
    alerts = d.finalize()
    assert alerts and "sqlmap" in alerts[0].title


def test_sensitive_path_success_is_high():
    d = SensitivePath()
    d.feed(_web("2.2.2.2", "/.env", status=200))
    a = d.finalize()[0]
    assert a.severity == "high"


def test_sensitive_path_miss_is_low():
    d = SensitivePath()
    d.feed(_web("3.3.3.3", "/.git/config", status=404))
    a = d.finalize()[0]
    assert a.severity == "low"


# --- end to end ------------------------------------------------------------
def test_analyze_files_end_to_end(tmp_path):
    auth = tmp_path / "auth.log"
    lines = [f"Dec  2 13:25:0{i%10} h sshd[1]: Failed password for root from 4.4.4.4 port 1 ssh2"
             for i in range(8)]
    auth.write_text("\n".join(lines) + "\n")

    web = tmp_path / "access.log"
    weblines = [f'4.4.4.4 - - [02/Dec/2026:13:25:01 +0000] "GET /x{i} HTTP/1.1" 404 1 "-" "nikto/2"'
                for i in range(25)]
    web.write_text("\n".join(weblines) + "\n")

    store = AnalysisStore(":memory:")
    summary = analyze_files([str(auth), str(web)], store, "auto")
    assert summary["parsed"] == 33
    alerts = store.alerts()
    rules = {a["rule"] for a in alerts}
    assert "ssh-bruteforce" in rules
    assert "web-scan" in rules
    assert "scanner-ua" in rules
    stats = store.stats()
    assert stats["unique_ips"] == 1
    store.close()


def test_engine_sorts_by_severity():
    eng = Engine(default_detectors(ssh_threshold=2, scan_threshold=2))
    for _ in range(3):
        eng.feed(_ssh_fail("1.2.3.4"))
    eng.feed(parse_ssh("Dec  2 13:30:00 h sshd[1]: Accepted password for root from 1.2.3.4 port 1 ssh2"))
    alerts = eng.alerts()
    assert alerts[0].severity == "critical"  # breach sorts first


def test_parse_line_auto():
    assert parse_line("garbage", "auto") is None
    assert parse_line("Dec  2 13:25:01 h sshd[1]: Failed password for root from 1.2.3.4 port 1 ssh2").source == "ssh"
