"""Offline CLI checks with synthetic input only."""
from pathlib import Path
import subprocess
import tempfile
import unittest

VM = Path(__file__).resolve().parents[1] / 'target/release/vmctl'


class DownloadProfileTests(unittest.TestCase):
    def test_local_permissions_redaction_and_refusal(self):
        marker = b'B' * 42 + b'E='
        profile = (b'[Interface]\nPrivateKey=' + marker +
                   b'\nAddress=10.1.2.3/32\n[Peer]\nPublicKey=' + marker +
                   b'\nEndpoint=1.1.1.1:443\nAllowedIPs=0.0.0.0/0\n')
        with tempfile.TemporaryDirectory() as root:
            path = Path(root) / 'synthetic.conf'
            for mode, content, expected in [
                (0o600, profile, 0), (0o644, profile, 1), (0o600, profile + b'PostUp=false\n', 1),
                (0o600, profile + b'#' * 16384, 1), (0o600, b'', 1),
            ]:
                path.write_bytes(content)
                path.chmod(mode)
                with path.open('rb') as source:
                    r = subprocess.run([VM, 'secure-download-check'], stdin=source,
                                       capture_output=True, timeout=3)
                self.assertEqual(r.returncode, expected)
                self.assertNotIn(marker, r.stdout + r.stderr)
                self.assertNotIn(b'1.1.1.1', r.stdout + r.stderr)
                if expected == 0:
                    self.assertIn(b'Internet disabled', r.stdout)
            for command in ('secure-download-check', 'secure-download', 'secure-egress'):
                r = subprocess.run([VM, command], input=profile, capture_output=True, timeout=3)
                self.assertNotEqual(r.returncode, 0)
                self.assertNotIn(marker, r.stdout + r.stderr)
