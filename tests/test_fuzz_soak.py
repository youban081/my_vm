"""The day-long regression must fail closed on partial Rust output."""
import unittest

from tools.fuzz_soak import parse_results


class SoakResults(unittest.TestCase):
    def setUp(self):
        self.output = (
            '[fuzz-long] target=cow_aead seed=0x11 iters=42 elapsed=30.00s\n'
            '[fuzz-long] target=vault_custody seed=0x12 iters=128 elapsed=30.01s\n'
            'test result: ok. 2 passed; 0 failed; 9 filtered out\n'
        )

    def test_complete(self):
        rows = parse_results('session_store', self.output, 300)
        self.assertEqual([r['iterations'] for r in rows], [42, 128])

    def test_reject_incomplete_or_unexpected_output(self):
        for old, new in (
            ('vault_custody', 'cow_aead'), ('vault_custody', 'unknown'),
            ('iters=42', 'iters=0'), ('30.00s', '29.99s'),
            ('0 failed', '1 failed'), ('test result: ok.', 'test result: FAILED.'),
        ):
            with self.subTest(change=new), self.assertRaises(RuntimeError):
                parse_results('session_store', self.output.replace(old, new), 300)
