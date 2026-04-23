"""Map file paths to the process that most recently opened them, using psutil."""
from __future__ import annotations
import os
import time
import threading
from typing import Optional, Tuple, Dict

import psutil


class ProcessTracker:
    """
    Best-effort attribution of a file event to a process.
    psutil cannot directly tell which process triggered an inotify event,
    so we look for a process currently holding the file open, falling back
    to the busiest disk-IO process in the last second.
    """

    def __init__(self, refresh_interval: float = 1.0):
        self._refresh_interval = refresh_interval
        self._lock = threading.Lock()
        self._last_io: Dict[int, Tuple[str, int]] = {}  # pid -> (name, write_bytes)
        self._busiest: Tuple[Optional[int], Optional[str]] = (None, None)
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._loop, daemon=True)

    def start(self):
        self._thread.start()

    def stop(self):
        self._stop.set()

    def _loop(self):
        while not self._stop.is_set():
            try:
                snapshot: Dict[int, Tuple[str, int]] = {}
                deltas = []
                for p in psutil.process_iter(["pid", "name", "io_counters"]):
                    try:
                        io = p.info["io_counters"]
                        if io is None:
                            continue
                        wb = io.write_bytes
                        snapshot[p.info["pid"]] = (p.info["name"] or "", wb)
                        prev = self._last_io.get(p.info["pid"])
                        if prev:
                            deltas.append((wb - prev[1], p.info["pid"], p.info["name"] or ""))
                    except (psutil.NoSuchProcess, psutil.AccessDenied):
                        continue
                with self._lock:
                    self._last_io = snapshot
                    if deltas:
                        deltas.sort(reverse=True)
                        top = deltas[0]
                        self._busiest = (top[1], top[2]) if top[0] > 0 else (None, None)
                    else:
                        self._busiest = (None, None)
            except Exception:
                pass
            self._stop.wait(self._refresh_interval)

    def attribute(self, path: str) -> Tuple[Optional[int], str]:
        """Return (pid, process_name) responsible for the event, best-effort."""
        # 1) Try: a process currently has this file open.
        try:
            for p in psutil.process_iter(["pid", "name", "open_files"]):
                try:
                    files = p.info["open_files"] or []
                    for of in files:
                        if of.path == path:
                            return p.info["pid"], p.info["name"] or ""
                except (psutil.NoSuchProcess, psutil.AccessDenied):
                    continue
        except Exception:
            pass
        # 2) Fallback: busiest writer in the last interval.
        with self._lock:
            pid, name = self._busiest
        return pid, (name or "unknown")
