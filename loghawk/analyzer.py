"""Glue: read log files, parse them, run detectors, persist results.

Supports a one-shot batch analysis and a ``follow`` mode that tails growing
files and re-evaluates detections periodically (for the live dashboard).
"""

from __future__ import annotations

import time
from pathlib import Path
from typing import Iterator

from .detectors import Engine, default_detectors
from .parsers import detect_format, parse_line
from .store import AnalysisStore


def read_lines(path: str) -> Iterator[str]:
    """Yield lines from a file, tolerating undecodable bytes."""
    with open(path, "r", encoding="utf-8", errors="replace") as fh:
        yield from fh


def sniff_format(paths: list[str], sample_size: int = 200) -> str:
    sample: list[str] = []
    for p in paths:
        try:
            for line in read_lines(p):
                sample.append(line)
                if len(sample) >= sample_size:
                    break
        except OSError:
            continue
        if len(sample) >= sample_size:
            break
    return detect_format(sample)


def analyze_files(paths: list[str], store: AnalysisStore, fmt: str = "auto",
                  engine: Engine | None = None) -> dict:
    """One-shot analysis. Returns a small summary dict."""
    engine = engine or Engine()
    parsed = skipped = 0
    batch: list = []
    for path in paths:
        try:
            for line in read_lines(path):
                if not line.strip():
                    continue
                entry = parse_line(line, fmt)
                if entry is None:
                    skipped += 1
                    continue
                parsed += 1
                engine.feed(entry)
                batch.append(entry)
                if len(batch) >= 1000:
                    store.record_entries(batch)
                    batch.clear()
        except OSError as ex:
            raise OSError(f"cannot read {path}: {ex}") from ex
    if batch:
        store.record_entries(batch)
    alerts = engine.alerts()
    store.replace_alerts(alerts)
    return {"parsed": parsed, "skipped": skipped, "alerts": len(alerts), "format": fmt}


def follow_files(paths: list[str], store: AnalysisStore, fmt: str = "auto",
                 engine: Engine | None = None, reeval_every: float = 2.0,
                 stop=lambda: False) -> None:
    """Tail files, feeding new lines and re-evaluating alerts periodically.

    ``stop`` is a callable polled between reads so a caller can end the loop.
    """
    engine = engine or Engine()
    handles = {p: open(p, "r", encoding="utf-8", errors="replace") for p in paths}
    for fh in handles.values():
        fh.seek(0, 2)  # start at end: only new lines
    last_eval = 0.0
    try:
        while not stop():
            got = False
            for fh in handles.values():
                for line in fh:
                    if not line.strip():
                        continue
                    entry = parse_line(line, fmt)
                    if entry is None:
                        continue
                    engine.feed(entry)
                    store.record_entry(entry)
                    got = True
            now = time.monotonic()
            if got or (now - last_eval) >= reeval_every:
                store.commit()
                store.replace_alerts(engine.alerts())
                last_eval = now
            time.sleep(0.3)
    finally:
        for fh in handles.values():
            fh.close()


def resolve_paths(raw: list[str]) -> list[str]:
    """Expand and validate the given paths, raising on anything unreadable."""
    out = []
    for r in raw:
        p = Path(r).expanduser()
        if not p.exists():
            raise FileNotFoundError(r)
        if not p.is_file():
            raise ValueError(f"not a file: {r}")
        out.append(str(p))
    if not out:
        raise ValueError("no input files")
    return out
