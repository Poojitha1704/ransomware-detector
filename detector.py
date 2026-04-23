"""
Behavior-based ransomware detector.

Combines four indicators:
  1. Rapid mass file modifications
  2. Bulk renames / suspicious extensions
  3. High Shannon entropy on modified files
  4. A single process touching many files quickly

Multiple indicators within ALERT_COMBINE_WINDOW escalate to CRITICAL.
"""
from __future__ import annotations
import os
import time
import threading
from collections import deque, defaultdict
from dataclasses import dataclass, field
from typing import Deque, Dict, List, Optional

import psutil

from config import (
    MOD_WINDOW_SECONDS, MOD_COUNT_THRESHOLD,
    RENAME_WINDOW_SECONDS, RENAME_COUNT_THRESHOLD, SUSPICIOUS_EXTENSIONS,
    ENTROPY_THRESHOLD,
    PROC_WINDOW_SECONDS, PROC_EVENT_THRESHOLD,
    ALERT_COMBINE_WINDOW, ALERT_COMBINE_INDICATORS,
    WHITELIST_PROCESSES, SIMULATE_AUTO_KILL, ENABLE_REAL_KILL,
)
from utils import log_alert, now_iso


@dataclass
class Indicator:
    name: str
    timestamp: float
    process: str = ""
    pid: Optional[int] = None
    details: str = ""


class Detector:
    def __init__(self, on_alert=None):
        self._lock = threading.Lock()
        self.mod_times: Deque[float] = deque()
        self.rename_times: Deque[float] = deque()
        self.proc_events: Dict[int, Deque[float]] = defaultdict(deque)
        self.recent_indicators: Deque[Indicator] = deque()
        self.alerts: List[dict] = []
        self.on_alert = on_alert  # callback(alert_dict)

    # ---- per-event entry points ----
    def record_modify(self, path: str, process: str, pid: Optional[int], entropy: float):
        if self._whitelisted(process):
            return
        now = time.time()
        with self._lock:
            self.mod_times.append(now)
            self._trim(self.mod_times, now, MOD_WINDOW_SECONDS)
            if pid is not None:
                self.proc_events[pid].append(now)
                self._trim(self.proc_events[pid], now, PROC_WINDOW_SECONDS)

            indicators: List[Indicator] = []
            if len(self.mod_times) >= MOD_COUNT_THRESHOLD:
                indicators.append(Indicator(
                    "rapid_modifications", now, process, pid,
                    f"{len(self.mod_times)} mods in {MOD_WINDOW_SECONDS}s",
                ))
            if entropy >= ENTROPY_THRESHOLD:
                indicators.append(Indicator(
                    "high_entropy", now, process, pid,
                    f"{path} entropy={entropy:.2f}",
                ))
            if pid is not None and len(self.proc_events[pid]) >= PROC_EVENT_THRESHOLD:
                indicators.append(Indicator(
                    "process_burst", now, process, pid,
                    f"pid={pid} {len(self.proc_events[pid])} events in {PROC_WINDOW_SECONDS}s",
                ))
            for ind in indicators:
                self._raise(ind)

    def record_rename(self, src: str, dest: str, process: str, pid: Optional[int]):
        if self._whitelisted(process):
            return
        now = time.time()
        ext = os.path.splitext(dest)[1].lower()
        with self._lock:
            self.rename_times.append(now)
            self._trim(self.rename_times, now, RENAME_WINDOW_SECONDS)
            if ext in SUSPICIOUS_EXTENSIONS:
                self._raise(Indicator(
                    "suspicious_extension", now, process, pid,
                    f"{src} -> {dest}",
                ))
            if len(self.rename_times) >= RENAME_COUNT_THRESHOLD:
                self._raise(Indicator(
                    "bulk_rename", now, process, pid,
                    f"{len(self.rename_times)} renames in {RENAME_WINDOW_SECONDS}s",
                ))

    # ---- helpers ----
    @staticmethod
    def _trim(dq: Deque[float], now: float, window: float):
        while dq and now - dq[0] > window:
            dq.popleft()

    @staticmethod
    def _whitelisted(process: str) -> bool:
        return (process or "").lower() in WHITELIST_PROCESSES

    def _raise(self, ind: Indicator):
        # Deduplicate: same indicator name within 2s -> ignore
        for prev in reversed(self.recent_indicators):
            if prev.name == ind.name and ind.timestamp - prev.timestamp < 2:
                return
        self.recent_indicators.append(ind)
        # trim combine window
        while self.recent_indicators and ind.timestamp - self.recent_indicators[0].timestamp > ALERT_COMBINE_WINDOW:
            self.recent_indicators.popleft()

        distinct = {i.name for i in self.recent_indicators}
        severity = "CRITICAL" if len(distinct) >= ALERT_COMBINE_INDICATORS else "WARNING"

        alert = {
            "timestamp": now_iso(),
            "severity": severity,
            "indicator": ind.name,
            "process": ind.process or "unknown",
            "pid": ind.pid if ind.pid is not None else "",
            "details": ind.details,
        }
        self.alerts.append(alert)
        log_alert(alert)
        print(f"[{alert['severity']}] {alert['indicator']} :: "
              f"{alert['process']}({alert['pid']}) :: {alert['details']}")

        if severity == "CRITICAL":
            self._maybe_kill(ind.pid, ind.process)
        if self.on_alert:
            try:
                self.on_alert(alert)
            except Exception:
                pass

    def _maybe_kill(self, pid: Optional[int], name: str):
        if pid is None:
            return
        if SIMULATE_AUTO_KILL or not ENABLE_REAL_KILL:
            print(f"[SIMULATION] Would terminate suspicious process {name}({pid})")
            return
        try:
            psutil.Process(pid).terminate()
            print(f"[ACTION] Terminated {name}({pid})")
        except (psutil.NoSuchProcess, psutil.AccessDenied) as e:
            print(f"[ACTION-FAILED] {name}({pid}): {e}")
