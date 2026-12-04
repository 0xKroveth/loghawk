# LogHawk — by 0xKroveth

An interactive, **defensive log analyzer / mini-SIEM** written in Python: point
it at your `auth.log` and web access logs and it parses them, correlates events
per source IP, and raises **colour-coded alerts** for brute-force attacks,
endpoint enumeration, injection attempts, scanner traffic and sensitive-path
probing — in a terminal report, as JSON, or on a live web dashboard it can keep
updating while it tails the files.

Part of the Hawk toolkit alongside
[VulnHawk](https://github.com/0xKroveth/vulnhawk) (web scanning),
[NetHawk](https://github.com/0xKroveth/nethawk) (network recon),
[FuzzHawk](https://github.com/0xKroveth/fuzzhawk) (content/parameter fuzzing),
and [HoneyHawk](https://github.com/0xKroveth/honeyhawk) (honeypot). Where the
others are offensive/recon, **LogHawk is blue-team**: it turns noisy log files
into a ranked list of what actually looks like an attack. Built as a portfolio
project: pluggable detectors, sliding-time-window correlation, a thread-safe
SQLite store, and a dependency-free web dashboard.

> **Note.** LogHawk only *reads* logs. It never executes, interprets or acts on
> anything it finds — parsing and classification are pure pattern matching for
> reporting. Run it against logs you are authorized to review.

## Detections

| Rule | Severity | What it catches |
|------|----------|-----------------|
| `ssh-bruteforce` | high | Many failed SSH logins from one IP (sliding time window) |
| `ssh-breach` | critical | A **successful** SSH login from an IP that just brute-forced — possible compromise |
| `web-scan` | medium | One IP generating many `404`s — directory/content discovery (dirbusting) |
| `web-attack` | high | SQLi / XSS / path-traversal / command-injection / Log4Shell payloads in request paths |
| `scanner-ua` | medium | Known scanner User-Agents (sqlmap, nikto, nmap, gobuster, nuclei, ffuf, …) |
| `sensitive-path` | high / low | Probing of `.env`, `.git`, `wp-login`, `/admin`, `id_rsa`, `/actuator`… (high when one succeeds) |
| `error-spike` | medium | An unusual volume of `5xx` server errors |

Supported formats: **SSH / `auth.log`** (syslog `sshd` lines) and **web access
logs** (nginx / Apache *combined*). Mixed files in a single run are parsed
line-by-line, so you can throw both at it at once.

## Install

```bash
git clone https://github.com/0xKroveth/loghawk.git
cd loghawk
python3 -m venv .venv && source .venv/bin/activate
pip install -e .
```

## Usage

It's **interactive** — run it and answer the prompts:

```bash
loghawk
```

```
Log files to analyse (space/comma separated; blank = /var/log/auth.log, /var/log/nginx/access.log):
Serve the live dashboard afterwards? (y/N) y
```

Or pass files directly:

```bash
# One-shot report in the terminal
loghawk /var/log/auth.log /var/log/nginx/access.log --yes

# Live mini-SIEM: tail the files and watch alerts on the dashboard
loghawk /var/log/auth.log /var/log/nginx/access.log --follow

# Machine-readable output (banner goes to stderr, JSON stays clean on stdout)
loghawk /var/log/auth.log --yes --json > alerts.json
```

The dashboard serves at `http://127.0.0.1:8089` (purple-themed, polls a small
JSON API), showing alert count by severity, top source IPs, status-code mix and
the full ranked alert table.

### Flags (automation)

| Flag | Purpose |
|------|---------|
| `paths...` | Log files to analyse |
| `--format {auto,ssh,web}` | Force a parser (default: auto, per line) |
| `--db PATH` | Persist entries/alerts to SQLite (default: in-memory) |
| `--dashboard` | Serve the live web dashboard after analysis |
| `--dashboard-port N` | Dashboard port (default 8089) |
| `--follow` | Tail the files and keep detecting live (implies dashboard) |
| `--ssh-threshold N` | Failed SSH logins per IP before a brute-force alert (default 5) |
| `--scan-threshold N` | `404`s per IP before an enumeration alert (default 20) |
| `--json` | Print alerts as JSON instead of a table |
| `--yes` | Accept defaults without prompting (automation) |

## Architecture

```
loghawk/
├── models.py      LogEntry + Alert dataclasses, severity ordering
├── parsers.py     SSH/auth + nginx/apache parsers, format sniffing
├── detectors.py   pluggable Detector rules + Engine (correlation, windows)
├── store.py       thread-safe SQLite store (entries + alerts), dashboard stats
├── analyzer.py    read → parse → detect → persist; batch + follow (tail) modes
├── dashboard.py   dependency-free stdlib web dashboard + JSON API
├── report.py      colour-coded terminal report (rich)
└── cli.py         interactive prompts, auto-detect, flags
```

Writing a new detection is just subclassing `Detector` (`feed` entries,
`finalize` into alerts) and adding it to `default_detectors()`.

## Development

```bash
pip install -e ".[dev]"
pytest        # parsers, each detector, sorting + end-to-end analysis
```

## License

MIT — see [LICENSE](LICENSE).
