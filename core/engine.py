"""
FIM Core Engine
---------------
Handles hashing, scanning, SQLite baseline + event storage,
severity classification, and exclude-pattern filtering.
"""

import os
import hashlib
import sqlite3
import fnmatch
import datetime
import threading
from pathlib import Path
from typing import Dict, List, Optional, Callable

DB_FILE = "fim_data.db"

# ─── Severity Rules ───────────────────────────────────────────────────────────
CRITICAL_PATTERNS = ["*.py", "*.sh", "*.bat", "*.exe", "*.dll", "*.so",
                     "passwd", "shadow", "sudoers", "*.pem", "*.key"]
HIGH_PATTERNS     = ["*.json", "*.yaml", "*.yml", "*.env", "*.cfg", "*.conf", "*.ini"]
MEDIUM_PATTERNS   = ["*.txt", "*.md", "*.log", "*.csv"]


def classify_severity(filepath: str, event_type: str) -> str:
    name = os.path.basename(filepath).lower()
    if event_type == "DELETED":
        return "CRITICAL"
    for pat in CRITICAL_PATTERNS:
        if fnmatch.fnmatch(name, pat):
            return "CRITICAL"
    for pat in HIGH_PATTERNS:
        if fnmatch.fnmatch(name, pat):
            return "HIGH"
    for pat in MEDIUM_PATTERNS:
        if fnmatch.fnmatch(name, pat):
            return "MEDIUM"
    return "LOW"


# ─── Database Layer ───────────────────────────────────────────────────────────
class Database:
    def __init__(self, db_path: str = DB_FILE):
        self.db_path = db_path
        self._local = threading.local()
        self._init_db()

    def _conn(self):
        if not hasattr(self._local, "conn") or self._local.conn is None:
            self._local.conn = sqlite3.connect(self.db_path, check_same_thread=False)
            self._local.conn.row_factory = sqlite3.Row
        return self._local.conn

    def _init_db(self):
        conn = sqlite3.connect(self.db_path)
        conn.executescript("""
            CREATE TABLE IF NOT EXISTS baseline (
                filepath    TEXT PRIMARY KEY,
                file_hash   TEXT NOT NULL,
                size_bytes  INTEGER,
                updated_at  TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS events (
                id          INTEGER PRIMARY KEY AUTOINCREMENT,
                filepath    TEXT NOT NULL,
                event_type  TEXT NOT NULL,       -- ADDED | MODIFIED | DELETED
                severity    TEXT NOT NULL,        -- LOW | MEDIUM | HIGH | CRITICAL
                old_hash    TEXT,
                new_hash    TEXT,
                directory   TEXT,
                created_at  TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS watched_dirs (
                path        TEXT PRIMARY KEY,
                added_at    TEXT NOT NULL,
                active      INTEGER DEFAULT 1
            );
        """)
        conn.commit()
        conn.close()

    # Baseline
    def save_baseline(self, file_hashes: Dict[str, dict]):
        conn = self._conn()
        now = datetime.datetime.now().isoformat()
        conn.executemany(
            "INSERT OR REPLACE INTO baseline(filepath, file_hash, size_bytes, updated_at) VALUES(?,?,?,?)",
            [(fp, d["hash"], d["size"], now) for fp, d in file_hashes.items()]
        )
        conn.commit()

    def load_baseline(self) -> Dict[str, dict]:
        rows = self._conn().execute("SELECT filepath, file_hash, size_bytes FROM baseline").fetchall()
        return {r["filepath"]: {"hash": r["file_hash"], "size": r["size_bytes"]} for r in rows}

    def clear_baseline(self):
        self._conn().execute("DELETE FROM baseline")
        self._conn().commit()

    # Events
    def log_event(self, filepath, event_type, severity, old_hash=None, new_hash=None, directory=None):
        now = datetime.datetime.now().isoformat()
        self._conn().execute(
            "INSERT INTO events(filepath,event_type,severity,old_hash,new_hash,directory,created_at) VALUES(?,?,?,?,?,?,?)",
            (filepath, event_type, severity, old_hash, new_hash, directory, now)
        )
        self._conn().commit()

    def get_events(self, limit=200, severity=None) -> List[dict]:
        q = "SELECT * FROM events"
        params = []
        if severity:
            q += " WHERE severity=?"
            params.append(severity)
        q += " ORDER BY created_at DESC LIMIT ?"
        params.append(limit)
        rows = self._conn().execute(q, params).fetchall()
        return [dict(r) for r in rows]

    def get_stats(self) -> dict:
        conn = self._conn()
        total   = conn.execute("SELECT COUNT(*) FROM events").fetchone()[0]
        by_type = conn.execute("SELECT event_type, COUNT(*) as c FROM events GROUP BY event_type").fetchall()
        by_sev  = conn.execute("SELECT severity,  COUNT(*) as c FROM events GROUP BY severity").fetchall()
        return {
            "total": total,
            "by_type": {r["event_type"]: r["c"] for r in by_type},
            "by_severity": {r["severity"]: r["c"] for r in by_sev},
        }

    # Watched dirs
    def add_dir(self, path: str):
        now = datetime.datetime.now().isoformat()
        self._conn().execute(
            "INSERT OR IGNORE INTO watched_dirs(path, added_at) VALUES(?,?)", (path, now))
        self._conn().commit()

    def get_dirs(self) -> List[str]:
        rows = self._conn().execute("SELECT path FROM watched_dirs WHERE active=1").fetchall()
        return [r["path"] for r in rows]


# ─── Scanner ──────────────────────────────────────────────────────────────────
def calculate_hash(filepath: str) -> Optional[str]:
    sha256 = hashlib.sha256()
    try:
        with open(filepath, "rb") as f:
            for chunk in iter(lambda: f.read(65536), b""):
                sha256.update(chunk)
        return sha256.hexdigest()
    except (IOError, PermissionError, OSError):
        return None


def scan_directory(path: str, exclude_patterns: List[str] = None) -> Dict[str, dict]:
    exclude_patterns = exclude_patterns or []
    results = {}
    for root, dirs, files in os.walk(path):
        # Prune excluded dirs
        dirs[:] = [d for d in dirs
                   if not any(fnmatch.fnmatch(d, p) for p in exclude_patterns)]
        for name in files:
            if any(fnmatch.fnmatch(name, p) for p in exclude_patterns):
                continue
            fp = os.path.normpath(os.path.join(root, name))
            h = calculate_hash(fp)
            if h:
                try:
                    size = os.path.getsize(fp)
                except OSError:
                    size = 0
                results[fp] = {"hash": h, "size": size}
    return results


# ─── Monitor ──────────────────────────────────────────────────────────────────
class FIMMonitor:
    def __init__(self, db: Database, exclude_patterns: List[str] = None,
                 alert_callback: Callable = None):
        self.db = db
        self.exclude = exclude_patterns or [".git", "__pycache__", "*.tmp", "*.pyc"]
        self.alert_callback = alert_callback  # fn(event_dict)
        self._stop_event = threading.Event()

    def create_baseline(self, directories: List[str]):
        self.db.clear_baseline()
        all_hashes = {}
        for d in directories:
            d = os.path.normpath(d)
            if not os.path.isdir(d):
                raise NotADirectoryError(f"Not a directory: {d}")
            self.db.add_dir(d)
            all_hashes.update(scan_directory(d, self.exclude))
        self.db.save_baseline(all_hashes)
        return len(all_hashes)

    def _check_once(self, directories: List[str], baseline: Dict[str, dict]):
        for d in directories:
            current = scan_directory(d, self.exclude)
            events = []

            for fp, old in baseline.items():
                if not fp.startswith(os.path.normpath(d)):
                    continue
                if fp not in current:
                    events.append({"filepath": fp, "event_type": "DELETED",
                                   "old_hash": old["hash"], "new_hash": None, "directory": d})
                elif current[fp]["hash"] != old["hash"]:
                    events.append({"filepath": fp, "event_type": "MODIFIED",
                                   "old_hash": old["hash"], "new_hash": current[fp]["hash"], "directory": d})

            for fp in current:
                if fp not in baseline:
                    events.append({"filepath": fp, "event_type": "ADDED",
                                   "old_hash": None, "new_hash": current[fp]["hash"], "directory": d})

            for ev in events:
                ev["severity"] = classify_severity(ev["filepath"], ev["event_type"])
                self.db.log_event(**ev)
                if self.alert_callback:
                    self.alert_callback(ev)

            # Update baseline in memory
            for fp in list(baseline.keys()):
                if fp.startswith(os.path.normpath(d)):
                    del baseline[fp]
            baseline.update(current)

        return baseline

    def start(self, directories: List[str], interval: int = 10):
        baseline = self.db.load_baseline()
        if not baseline:
            raise RuntimeError("No baseline found. Run --init first.")
        self._stop_event.clear()
        while not self._stop_event.is_set():
            baseline = self._check_once(directories, baseline)
            self._stop_event.wait(interval)

    def stop(self):
        self._stop_event.set()
