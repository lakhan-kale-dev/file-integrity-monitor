"""
Unit Tests — notifications/notifier.py
Run: python -m pytest tests/ -v
"""

import sys
import os
import time
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from notifications.notifier import RateLimiter


class TestRateLimiter(unittest.TestCase):
    def test_first_alert_always_passes(self):
        rl = RateLimiter(cooldown=60)
        self.assertTrue(rl.should_alert("/tmp/file.txt", "LOW"))

    def test_second_alert_blocked_within_cooldown(self):
        rl = RateLimiter(cooldown=60)
        rl.should_alert("/tmp/file.txt", "LOW")
        self.assertFalse(rl.should_alert("/tmp/file.txt", "LOW"))

    def test_critical_always_bypasses_cooldown(self):
        rl = RateLimiter(cooldown=60)
        rl.should_alert("/tmp/file.py", "CRITICAL")
        # Even within cooldown, CRITICAL should pass
        self.assertTrue(rl.should_alert("/tmp/file.py", "CRITICAL"))

    def test_different_files_independent(self):
        rl = RateLimiter(cooldown=60)
        rl.should_alert("/tmp/a.txt", "LOW")
        # Different file should still pass
        self.assertTrue(rl.should_alert("/tmp/b.txt", "LOW"))

    def test_alert_passes_after_cooldown(self):
        rl = RateLimiter(cooldown=1)  # 1 second cooldown for testing
        rl.should_alert("/tmp/file.txt", "LOW")
        time.sleep(1.1)
        self.assertTrue(rl.should_alert("/tmp/file.txt", "LOW"))

    def test_clear_resets_state(self):
        rl = RateLimiter(cooldown=60)
        rl.should_alert("/tmp/file.txt", "LOW")
        rl.clear()
        self.assertTrue(rl.should_alert("/tmp/file.txt", "LOW"))


if __name__ == "__main__":
    unittest.main()
