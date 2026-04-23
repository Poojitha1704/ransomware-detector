"""Shared utilities: logging, entropy, state persistence."""
from __future__ import annotations
import csv
import json
import math
import os
import threading
from datetime import datetime
from pathlib import Path
from typing import Any, Dict

import numpy as np

from config import EVENTS_LOG, ALERTS_LOG, STATE_FILE, ENTROPY_SAMPLE_BYTES

_lock = threading.Lock()

EVENT_FIELDS = ["timestamp", "event_type", "path", "src_path", "process", "pid", "entropy"]
ALERT_FIELDS = ["timestamp", "severity", "indicator", "process", "pid", "details"]


def _ensure_csv(path: Path, fields):
    if not path.exists():
        with path.open("w", newline="", encoding="utf-8") as f:
            csv.DictWriter(f, fieldnames=fields).writeheader()


def now_iso() -> str:
    return datetime.now().isoformat(timespec="seconds")


def log_event(row: Dict[str, Any]) -> None:
    _ensure_csv(EVENTS_LOG, EVENT_FIELDS)
    with _lock, EVENTS_LOG.open("a", newline="", encoding="utf-8") as f:
        csv.DictWriter(f, fieldnames=EVENT_FIELDS).writerow(
            {k: row.get(k, "") for k in EVENT_FIELDS}
        )


def log_alert(row: Dict[str, Any]) -> None:
    _ensure_csv(ALERTS_LOG, ALERT_FIELDS)
    with _lock, ALERTS_LOG.open("a", newline="", encoding="utf-8") as f:
        csv.DictWriter(f, fieldnames=ALERT_FIELDS).writerow(
            {k: row.get(k, "") for k in ALERT_FIELDS}
        )


def shannon_entropy(path: str) -> float:
    """Shannon entropy in bits/byte. Returns 0.0 if file unreadable/empty."""
    try:
        with open(path, "rb") as f:
            data = f.read(ENTROPY_SAMPLE_BYTES)
        if not data:
            return 0.0
        arr = np.frombuffer(data, dtype=np.uint8)
        counts = np.bincount(arr, minlength=256).astype(np.float64)
        probs = counts / counts.sum()
        nz = probs[probs > 0]
        return float(-np.sum(nz * np.log2(nz)))
    except (OSError, PermissionError):
        return 0.0


def write_state(state: Dict[str, Any]) -> None:
    with _lock:
        STATE_FILE.write_text(json.dumps(state, default=str), encoding="utf-8")


def read_state() -> Dict[str, Any]:
    if not STATE_FILE.exists():
        return {}
    try:
        return json.loads(STATE_FILE.read_text(encoding="utf-8"))
    except json.JSONDecodeError:
        return {}
