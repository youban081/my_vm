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


class SoakVerdict(unittest.TestCase):
    def log(self, *events):
        import json
        return [json.dumps(e) for e in events]

    def test_complete_requires_matching_terminal(self):
        from tools.fuzz_soak import verdict
        start = {'event': 'start', 'rounds': 2, 'utc': 't0'}
        r1 = {'event': 'round_complete', 'round': 1, 'cumulative_iterations': 5}
        r2 = {'event': 'round_complete', 'round': 2, 'cumulative_iterations': 9}
        ok = verdict(self.log(start, r1, r2, {'event': 'complete', 'rounds': 2, 'iterations': 9}))
        self.assertEqual(ok['status'], 'complete')
        bad = verdict(self.log(start, r1, {'event': 'complete', 'rounds': 2, 'iterations': 5}))
        self.assertEqual(bad['status'], 'invalid')

    def test_stopped_and_open_runs_do_not_pass(self):
        from tools.fuzz_soak import verdict
        start = {'event': 'start', 'rounds': 288}
        r1 = {'event': 'round_complete', 'round': 1, 'cumulative_iterations': 5}
        self.assertEqual(verdict(self.log(start, r1))['status'], 'incomplete')
        stopped = verdict(self.log(start, r1, {'event': 'interrupted', 'signal': 'SIGTERM'}))
        self.assertEqual((stopped['status'], stopped['rounds_completed']), ('interrupted', 1))
        self.assertEqual(verdict(self.log(start, {'event': 'failed'}))['status'], 'failed')

    def test_malformed_logs_are_invalid(self):
        from tools.fuzz_soak import verdict
        start = {'event': 'start', 'rounds': 2}
        for lines in (
            ['not json'], self.log({'event': 'round_complete', 'round': 1}),
            self.log(start, {'event': 'round_complete', 'round': 2}),
            self.log(start, {'event': 'failed'}, {'event': 'round_complete', 'round': 1}),
            self.log(start, start), [],
        ):
            with self.subTest(lines=lines):
                self.assertEqual(verdict(lines)['status'], 'invalid')
