"""
SAFE ransomware-behavior simulator for testing the detector.

It only touches files inside the directory you pass in. It will:
  1. Create N dummy text files (if needed)
  2. Rapidly overwrite each file with random (high-entropy) bytes
  3. Rename each file with a `.locked` extension

DO NOT point this at real data. Use ./test_data.

Usage:
    python simulate_ransomware.py ./test_data --count 80
"""
from __future__ import annotations
import argparse
import os
import secrets
import time
from pathlib import Path


def make_dummy_files(target: Path, count: int):
    target.mkdir(parents=True, exist_ok=True)
    existing = list(target.glob("doc_*.txt"))
    for i in range(len(existing), count):
        (target / f"doc_{i:04d}.txt").write_text(
            f"Sample document #{i}\n" * 50, encoding="utf-8"
        )


def simulate(target: Path, count: int, delay: float):
    make_dummy_files(target, count)
    files = sorted(target.glob("doc_*.txt"))[:count]
    print(f"[sim] encrypting {len(files)} files in {target} ...")
    for f in files:
        # Overwrite with high-entropy random bytes (looks like encryption)
        f.write_bytes(secrets.token_bytes(4096))
        # Rename with suspicious extension
        f.rename(f.with_suffix(f.suffix + ".locked"))
        if delay:
            time.sleep(delay)
    print("[sim] done.")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("path", help="Directory to simulate ransomware in (must be safe/test).")
    ap.add_argument("--count", type=int, default=80, help="Number of files (default 80)")
    ap.add_argument("--delay", type=float, default=0.05,
                    help="Seconds between file ops (default 0.05)")
    args = ap.parse_args()
    simulate(Path(args.path).resolve(), args.count, args.delay)


if __name__ == "__main__":
    main()
