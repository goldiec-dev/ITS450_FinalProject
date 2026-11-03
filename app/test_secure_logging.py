"""Unit tests for the defensive helpers in secure_app.

Run:  cd app && python3 -m unittest -v test_secure_logging
"""

import json
import os
import tempfile
import unittest

os.environ["LOG_FILE"] = os.path.join(tempfile.mkdtemp(), "secure-test.log")

import secure_app  # noqa: E402


class SanitizeTests(unittest.TestCase):
    def test_line_breaks_are_escaped(self):
        out = secure_app.sanitize("a\r\nb")
        self.assertNotIn("\n", out)
        self.assertNotIn("\r", out)
        self.assertEqual(out, "a\\r\\nb")

    def test_other_control_chars_are_escaped(self):
        self.assertEqual(secure_app.sanitize("x\x1by\x00"), "x\\x1by\\x00")

    def test_long_values_are_truncated(self):
        out = secure_app.sanitize("A" * 500)
        self.assertTrue(out.endswith("...[truncated]"))
        self.assertLessEqual(len(out), secure_app.MAX_LOG_VALUE + len("...[truncated]"))

    def test_plain_values_unchanged(self):
        self.assertEqual(secure_app.sanitize("alice"), "alice")


class ValidationTests(unittest.TestCase):
    def test_allow_list(self):
        self.assertTrue(secure_app.USERNAME_RE.fullmatch("alice.b-1"))
        self.assertFalse(secure_app.USERNAME_RE.fullmatch("alice\nbob"))
        self.assertFalse(secure_app.USERNAME_RE.fullmatch(""))
        self.assertFalse(secure_app.USERNAME_RE.fullmatch("a" * 33))


class EndToEndTests(unittest.TestCase):
    """Any login request must produce exactly one valid JSON log line."""

    def setUp(self):
        self.client = secure_app.app.test_client()
        open(os.environ["LOG_FILE"], "w").close()

    def _lines(self):
        with open(os.environ["LOG_FILE"]) as f:
            return f.read().splitlines()

    def test_one_request_one_line(self):
        for name in ["alice", "not a valid\nname", "x" * 200]:
            open(os.environ["LOG_FILE"], "w").close()
            self.client.post("/login", data={"username": name, "password": "x"})
            lines = self._lines()
            self.assertEqual(len(lines), 1, lines)
            entry = json.loads(lines[0])
            self.assertIn("username", entry)
            self.assertIn("request_id", entry)


if __name__ == "__main__":
    unittest.main()
