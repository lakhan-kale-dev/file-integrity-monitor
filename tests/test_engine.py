"""
Unit Tests — core/engine.py
Run: python -m pytest tests/ -v
"""

import os
import sys
import tempfile
import shutil
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from core.engine import (
    Database, FIMMonitor, calculate_hash,
    scan_directory, classify_severity
)


class TestClassifySeverity(unittest.TestCase):
    def test_deleted_always_critical(self):
        self.assertEqual(classify_severity("any_file.txt", "DELETED"), "CRITICAL")

    def test_python_file_critical(self):
        self.assertEqual(classify_severity("script.py", "MODIFIED"), "CRITICAL")

    def test_pem_key_critical(self):
        self.assertEqual(classify_severity("server.pem", "ADDED"), "CRITICAL")

    def test_json_config_high(self):
        self.assertEqual(classify_severity("settings.json", "MODIFIED"), "HIGH")

    def test_env_file_high(self):
        self.assertEqual(classify_severity(".env", "ADDED"), "HIGH")

    def test_txt_file_medium(self):
        self.assertEqual(classify_severity("readme.txt", "MODIFIED"), "MEDIUM")

    def test_unknown_extension_low(self):
        self.assertEqual(classify_severity("image.png", "ADDED"), "LOW")


class TestCalculateHash(unittest.TestCase):
    def setUp(self):
        self.tmpdir = tempfile.mkdtemp()

    def tearDown(self):
        shutil.rmtree(self.tmpdir)

    def test_hash_is_64_chars(self):
        path = os.path.join(self.tmpdir, "test.txt")
        with open(path, "w") as f:
            f.write("hello world")
        h = calculate_hash(path)
        self.assertIsNotNone(h)
        self.assertEqual(len(h), 64)

    def test_same_content_same_hash(self):
        p1 = os.path.join(self.tmpdir, "a.txt")
        p2 = os.path.join(self.tmpdir, "b.txt")
        for p in [p1, p2]:
            with open(p, "w") as f:
                f.write("same content")
        self.assertEqual(calculate_hash(p1), calculate_hash(p2))

    def test_different_content_different_hash(self):
        p1 = os.path.join(self.tmpdir, "a.txt")
        p2 = os.path.join(self.tmpdir, "b.txt")
        with open(p1, "w") as f: f.write("content A")
        with open(p2, "w") as f: f.write("content B")
        self.assertNotEqual(calculate_hash(p1), calculate_hash(p2))

    def test_nonexistent_file_returns_none(self):
        self.assertIsNone(calculate_hash("/nonexistent/path/file.txt"))


class TestScanDirectory(unittest.TestCase):
    def setUp(self):
        self.tmpdir = tempfile.mkdtemp()

    def tearDown(self):
        shutil.rmtree(self.tmpdir)

    def _make(self, name, content="data"):
        p = os.path.join(self.tmpdir, name)
        os.makedirs(os.path.dirname(p), exist_ok=True)
        with open(p, "w") as f:
            f.write(content)
        return p

    def test_scans_all_files(self):
        self._make("a.txt"); self._make("b.txt"); self._make("sub/c.txt")
        results = scan_directory(self.tmpdir)
        self.assertEqual(len(results), 3)

    def test_exclude_pattern(self):
        self._make("keep.txt"); self._make("ignore.tmp")
        results = scan_directory(self.tmpdir, exclude_patterns=["*.tmp"])
        names = [os.path.basename(k) for k in results]
        self.assertIn("keep.txt", names)
        self.assertNotIn("ignore.tmp", names)

    def test_exclude_dir(self):
        self._make("good.txt"); self._make(".git/config")
        results = scan_directory(self.tmpdir, exclude_patterns=[".git"])
        names = [os.path.basename(k) for k in results]
        self.assertIn("good.txt", names)
        self.assertNotIn("config", names)


class TestDatabase(unittest.TestCase):
    def setUp(self):
        self.tmpdir = tempfile.mkdtemp()
        self.db = Database(os.path.join(self.tmpdir, "test.db"))

    def tearDown(self):
        shutil.rmtree(self.tmpdir)

    def test_save_and_load_baseline(self):
        data = {"/tmp/file.txt": {"hash": "abc123", "size": 100}}
        self.db.save_baseline(data)
        loaded = self.db.load_baseline()
        self.assertIn("/tmp/file.txt", loaded)
        self.assertEqual(loaded["/tmp/file.txt"]["hash"], "abc123")

    def test_log_and_get_events(self):
        self.db.log_event("/tmp/a.py", "MODIFIED", "CRITICAL",
                          old_hash="aaa", new_hash="bbb")
        events = self.db.get_events()
        self.assertEqual(len(events), 1)
        self.assertEqual(events[0]["event_type"], "MODIFIED")
        self.assertEqual(events[0]["severity"], "CRITICAL")

    def test_get_events_filter_severity(self):
        self.db.log_event("/a.py", "MODIFIED", "CRITICAL")
        self.db.log_event("/b.txt", "ADDED", "LOW")
        critical = self.db.get_events(severity="CRITICAL")
        self.assertEqual(len(critical), 1)

    def test_stats(self):
        self.db.log_event("/a.py", "DELETED", "CRITICAL")
        self.db.log_event("/b.json","MODIFIED","HIGH")
        stats = self.db.get_stats()
        self.assertEqual(stats["total"], 2)
        self.assertEqual(stats["by_severity"]["CRITICAL"], 1)

    def test_clear_baseline(self):
        self.db.save_baseline({"/x.txt": {"hash": "zzz", "size": 0}})
        self.db.clear_baseline()
        self.assertEqual(len(self.db.load_baseline()), 0)


class TestFIMMonitor(unittest.TestCase):
    def setUp(self):
        self.tmpdir = tempfile.mkdtemp()
        self.db     = Database(os.path.join(self.tmpdir, "test.db"))
        self.monitor= FIMMonitor(self.db, exclude_patterns=[])

    def tearDown(self):
        shutil.rmtree(self.tmpdir)

    def _make(self, name, content="data"):
        p = os.path.join(self.tmpdir, name)
        with open(p, "w") as f: f.write(content)
        return p

    def test_baseline_creation(self):
        self._make("a.txt"); self._make("b.txt")
        self.monitor.exclude = ["*.db"]   # exclude the test database file
        count = self.monitor.create_baseline([self.tmpdir])
        self.assertEqual(count, 2)

    def test_detects_new_file(self):
        self._make("a.txt")
        self.monitor.create_baseline([self.tmpdir])
        self._make("new.txt")   # add a file after baseline

        alerts = []
        self.monitor.alert_callback = alerts.append
        self.monitor._check_once([self.tmpdir], self.db.load_baseline())

        types = [a["event_type"] for a in alerts]
        self.assertIn("ADDED", types)

    def test_detects_modified_file(self):
        p = self._make("a.txt", "original")
        self.monitor.create_baseline([self.tmpdir])
        with open(p, "w") as f: f.write("modified content")

        alerts = []
        self.monitor.alert_callback = alerts.append
        self.monitor._check_once([self.tmpdir], self.db.load_baseline())

        types = [a["event_type"] for a in alerts]
        self.assertIn("MODIFIED", types)

    def test_detects_deleted_file(self):
        p = self._make("a.txt")
        self.monitor.create_baseline([self.tmpdir])
        os.remove(p)

        alerts = []
        self.monitor.alert_callback = alerts.append
        self.monitor._check_once([self.tmpdir], self.db.load_baseline())

        types = [a["event_type"] for a in alerts]
        self.assertIn("DELETED", types)


if __name__ == "__main__":
    unittest.main()
