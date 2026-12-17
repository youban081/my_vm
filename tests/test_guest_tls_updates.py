import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
import check_guest_tls_updates as updates  # noqa: E402

PINNED = '3.6.5-0.1ubuntu2'


class GuestTlsUpdateTests(unittest.TestCase):
    def run_with(self, entries):
        with tempfile.TemporaryDirectory() as tmp:
            for suite, version in entries:
                name = f'mirror_ubuntu_dists_{suite}_universe_binary-amd64_Packages'
                (Path(tmp) / name).write_text(
                    f'Package: other\nVersion: 9\n\nPackage: libmbedtls-dev\nVersion: {version}\n\n')
            old = updates.LISTS
            updates.LISTS = Path(tmp)
            try:
                return updates.listed_versions('libmbedtls-dev', 'universe')
            finally:
                updates.LISTS = old

    def test_finds_versions_per_suite_and_compares_debian_order(self):
        seen = self.run_with([('resolute', PINNED), ('resolute-security', '3.6.5-0.1ubuntu2.1')])
        self.assertIn(('3.6.5-0.1ubuntu2.1', 'resolute-security'), seen)
        self.assertTrue(updates.newer('3.6.5-0.1ubuntu2.1', PINNED))
        self.assertTrue(updates.newer('3.6.6-0ubuntu1', PINNED))
        self.assertFalse(updates.newer(PINNED, PINNED))
        self.assertFalse(updates.newer('3.6.5-0.1ubuntu1', PINNED))

    def test_other_packages_are_ignored(self):
        self.assertEqual(self.run_with([('resolute', PINNED)]), [('3.6.5-0.1ubuntu2', 'resolute')])


if __name__ == '__main__':
    unittest.main()
