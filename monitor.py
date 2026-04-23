"""
Real-time file system monitor.

Usage:
    python monitor.py <directory>

Watches recursively, attributes events to processes, computes entropy on
modifications, and feeds everything into the Detector.
"""
from __future__ import annotations
import os
import sys
import time
import argparse
from pathlib import Path

from watchdog.observers import Observer
from watchdog.events import FileSystemEventHandler

from config import LOG_DIR
from utils import log_event, shannon_entropy, now_iso, write_state
from detector import Detector
from process_tracker import ProcessTracker


class Handler(FileSystemEventHandler):
    def __init__(self, detector: Detector, tracker: ProcessTracker):
        self.detector = detector
        self.tracker = tracker
        self.event_count = 0
        self.start_time = time.time()

    def _attribute(self, path: str):
        try:
            pid, name = self.tracker.attribute(path)
        except Exception:
            pid, name = None, "unknown"
        return pid, name

    def on_created(self, event):
        if event.is_directory:
            return
        pid, name = self._attribute(event.src_path)
        log_event({"timestamp": now_iso(), "event_type": "created",
                   "path": event.src_path, "process": name, "pid": pid or ""})
        self._tick()

    def on_deleted(self, event):
        if event.is_directory:
            return
        pid, name = self._attribute(event.src_path)
        log_event({"timestamp": now_iso(), "event_type": "deleted",
                   "path": event.src_path, "process": name, "pid": pid or ""})
        self._tick()

    def on_modified(self, event):
        if event.is_directory:
            return
        pid, name = self._attribute(event.src_path)
        ent = shannon_entropy(event.src_path)
        log_event({"timestamp": now_iso(), "event_type": "modified",
                   "path": event.src_path, "process": name, "pid": pid or "",
                   "entropy": f"{ent:.3f}"})
        self.detector.record_modify(event.src_path, name, pid, ent)
        self._tick()

    def on_moved(self, event):
        if event.is_directory:
            return
        pid, name = self._attribute(event.dest_path)
        log_event({"timestamp": now_iso(), "event_type": "renamed",
                   "path": event.dest_path, "src_path": event.src_path,
                   "process": name, "pid": pid or ""})
        self.detector.record_rename(event.src_path, event.dest_path, name, pid)
        self._tick()

    def _tick(self):
        self.event_count += 1
        if self.event_count % 25 == 0:
            write_state({
                "running": True,
                "watched_since": self.start_time,
                "event_count": self.event_count,
                "last_event_at": now_iso(),
            })


def main():
    ap = argparse.ArgumentParser(description="Ransomware behavior monitor")
    ap.add_argument("path", help="Directory to monitor (recursively)")
    args = ap.parse_args()

    target = Path(args.path).resolve()
    if not target.exists():
        print(f"Path does not exist: {target}", file=sys.stderr)
        sys.exit(1)

    print(f"Monitoring: {target}")
    print(f"Logs: {LOG_DIR}")
    print("Press Ctrl+C to stop.\n")

    tracker = ProcessTracker()
    tracker.start()
    detector = Detector()
    handler = Handler(detector, tracker)
    observer = Observer()
    observer.schedule(handler, str(target), recursive=True)
    observer.start()
    write_state({"running": True, "watched_since": time.time(),
                 "event_count": 0, "target": str(target)})

    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        print("\nStopping...")
    finally:
        observer.stop()
        observer.join()
        tracker.stop()
        write_state({"running": False, "stopped_at": now_iso()})


if __name__ == "__main__":
    main()
