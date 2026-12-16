"""Exercise make clean-check without accessing the host session bus."""
import os
from pathlib import Path
import subprocess
import tempfile
import unittest


class CleanCheck(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.sessions = self.root / ".state/stage3/sessions"
        self.sessions.mkdir(parents=True)
        stub = self.root / "systemctl"
        stub.write_text('#!/bin/sh\nprintf "%s" "$UNITS"\nexit "$STATUS"\n')
        stub.chmod(0o700)

    def check(self, *, status=0, units="", clean=False):
        makefile = Path(__file__).resolve().parents[1] / "Makefile"
        result = subprocess.run(
            ["make", "-f", makefile, "clean-check"], cwd=self.root,
            env={"PATH": f"{self.root}:{os.defpath}", "STATUS": str(status), "UNITS": units},
            text=True, capture_output=True, timeout=5,
        )
        self.assertEqual(result.returncode == 0, clean, result)
        self.assertEqual("Host state clean" in result.stdout, clean, result)

    def test_empty_and_queryable(self):
        self.check(clean=True)

    def test_unavailable_or_busy_bus(self):
        self.check(status=1)
        self.check(units="vm-worker-test.scope")

    def test_unavailable_or_redirected_directory(self):
        self.sessions.rmdir()
        self.check()
        empty = self.root / "elsewhere"
        empty.mkdir()
        self.sessions.symlink_to(empty)
        self.check()

    def test_unusual_leftover_names(self):
        for name in ("\n", ".pending"):
            with self.subTest(name=name):
                entry = self.sessions / name
                entry.touch()
                self.check()
                entry.unlink()
