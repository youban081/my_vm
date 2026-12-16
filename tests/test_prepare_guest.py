"""Test provenance refusal before any guest package can be accepted."""
import hashlib
import stat
import subprocess
import tempfile
from pathlib import Path
import unittest
from unittest.mock import patch

from tools import prepare_guest


class GuestPreparationTests(unittest.TestCase):
    def setUp(self):
        self.folder = tempfile.TemporaryDirectory()
        self.addCleanup(self.folder.cleanup)
        self.root = Path(self.folder.name)
        self.package = {"name": "fixture", "version": "1", "suite": "test",
                        "filename": "pool/main/f/fixture.deb", "sha256": "a" * 64}
        self.index = self.root / "kr.archive.ubuntu.com_ubuntu_dists_test_main_binary-amd64_Packages"
        self.release = self.root / "kr.archive.ubuntu.com_ubuntu_dists_test_InRelease"
        self.index.write_text("Package: fixture\nVersion: 1\nFilename: pool/main/f/fixture.deb\nSHA256: " + "a" * 64 + "\n")
        content = self.index.read_bytes()
        self.release.write_text("SHA256:\n " + hashlib.sha256(content).hexdigest()
                                + f" {len(content)} main/binary-amd64/Packages\n")
        self.signer = "F6ECB3762474EDA9D21B7022871920D1991BC93C"

    @patch("tools.prepare_guest.subprocess.run")
    def test_wrong_archive_signer_is_rejected(self, run):
        run.return_value = subprocess.CompletedProcess([], 0, "[GNUPG:] VALIDSIG UNKNOWN ", "")
        with patch.object(prepare_guest, "APT_LISTS", self.root), self.assertRaisesRegex(RuntimeError, "signer"):
            prepare_guest.verify_metadata(self.package, self.signer)

    @patch("tools.prepare_guest.subprocess.run")
    def test_signed_index_tampering_is_rejected(self, run):
        run.return_value = subprocess.CompletedProcess([], 0, f"[GNUPG:] VALIDSIG {self.signer} ", "")
        self.index.write_bytes(self.index.read_bytes() + b"tampered")
        with patch.object(prepare_guest, "APT_LISTS", self.root), self.assertRaisesRegex(RuntimeError, "hash/size"):
            prepare_guest.verify_metadata(self.package, self.signer)

    @patch("tools.prepare_guest.subprocess.run")
    def test_pin_mismatch_is_rejected_after_signature_and_index_checks(self, run):
        run.return_value = subprocess.CompletedProcess([], 0, f"[GNUPG:] VALIDSIG {self.signer} ", "")
        self.package["sha256"] = "b" * 64
        with patch.object(prepare_guest, "APT_LISTS", self.root), self.assertRaisesRegex(RuntimeError, "pinned package"):
            prepare_guest.verify_metadata(self.package, self.signer)

    def test_newc_is_readable_by_system_cpio_and_deterministic(self):
        entries = [("dev", stat.S_IFDIR | 0o755, b"", 0, 0),
                   ("dev/console", stat.S_IFCHR | 0o600, b"", 5, 1),
                   ("init", stat.S_IFREG | 0o755, b"#!/bin/sh\n", 0, 0)]
        content = prepare_guest.newc(entries)
        self.assertEqual(content, prepare_guest.newc(entries))
        result = subprocess.run(["cpio", "--list", "--quiet"], input=content,
                                capture_output=True, check=True, timeout=5)
        self.assertEqual(result.stdout.decode().splitlines(), ["dev", "dev/console", "init"])


if __name__ == "__main__":
    unittest.main()
