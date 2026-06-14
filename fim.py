"""
File Integrity Monitor (FIM)
----------------------------
A simple security tool that watches a folder and alerts you when any
file inside it is added, modified, or deleted.

How it works:
1. "Baseline" mode  -> calculates SHA-256 hash of every file in the folder
                        and saves it to baseline.json
2. "Monitor" mode   -> repeatedly rescans the folder, compares new hashes
                        with the saved baseline, and raises an alert
                        (printed + written to fim_log.txt) whenever a
                        hash mismatch, new file, or deleted file is found.
"""

import os
import hashlib
import json
import time
import logging
import argparse

LOG_FILE = "fim_log.txt"
BASELINE_FILE = "baseline.json"

logging.basicConfig(
    filename=LOG_FILE,
    level=logging.INFO,
    format="%(asctime)s - %(levelname)s - %(message)s"
)


def calculate_hash(filepath):
    """Return the SHA-256 hash of a file's contents, or None if unreadable."""
    sha256 = hashlib.sha256()
    try:
        with open(filepath, "rb") as f:
            for chunk in iter(lambda: f.read(4096), b""):
                sha256.update(chunk)
        return sha256.hexdigest()
    except (IOError, PermissionError):
        return None


def scan_directory(path):
    """Walk through the directory and return {filepath: hash} for every file."""
    file_hashes = {}
    for root, _, files in os.walk(path):
        for name in files:
            filepath = os.path.join(root, name)
            file_hash = calculate_hash(filepath)
            if file_hash:
                file_hashes[filepath] = file_hash
    return file_hashes


def load_baseline():
    if os.path.exists(BASELINE_FILE):
        with open(BASELINE_FILE, "r") as f:
            return json.load(f)
    return {}


def save_baseline(data):
    with open(BASELINE_FILE, "w") as f:
        json.dump(data, f, indent=4)


def create_baseline(path):
    print(f"[+] Creating baseline for: {path}")
    hashes = scan_directory(path)
    save_baseline(hashes)
    print(f"[+] Baseline created with {len(hashes)} file(s).")
    logging.info(f"Baseline created for '{path}' with {len(hashes)} file(s).")


def monitor(path, interval):
    baseline = load_baseline()
    if not baseline:
        print("[!] No baseline found. Run with --init first.")
        return

    print(f"[*] Monitoring '{path}' every {interval} second(s)... (Ctrl+C to stop)")
    logging.info(f"Monitoring started for '{path}' (interval={interval}s).")

    try:
        while True:
            current = scan_directory(path)

            # Check for modified or deleted files
            for filepath, old_hash in baseline.items():
                if filepath not in current:
                    msg = f"[ALERT] File DELETED: {filepath}"
                    print(msg)
                    logging.warning(msg)
                elif current[filepath] != old_hash:
                    msg = f"[ALERT] File MODIFIED: {filepath}"
                    print(msg)
                    logging.warning(msg)

            # Check for new files
            for filepath in current:
                if filepath not in baseline:
                    msg = f"[ALERT] New file ADDED: {filepath}"
                    print(msg)
                    logging.warning(msg)

            baseline = current
            time.sleep(interval)
    except KeyboardInterrupt:
        print("\n[*] Monitoring stopped.")
        logging.info("Monitoring stopped by user.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Simple File Integrity Monitor (FIM)")
    parser.add_argument("path", help="Path of the directory to monitor")
    parser.add_argument("--init", action="store_true", help="Create a new baseline for the directory")
    parser.add_argument("--interval", type=int, default=10, help="Scan interval in seconds (default: 10)")
    args = parser.parse_args()

    if args.init:
        create_baseline(args.path)
    else:
        monitor(args.path, args.interval)
