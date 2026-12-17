"""Bounded offline repetition of this workspace's ten Rust regression tests."""
import argparse
from contextlib import ExitStack
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import signal
import subprocess
import sys
import time

ROOT = Path(__file__).resolve().parents[1]
EXPECTED = {
    'backend_kvm': {'virtio_blk', 'virtio_net', 'wine_page'},
    'session_manager': {'egress_firewall', 'events_broker', 'events_gui_report',
                        'intake_wine_wow', 'netsim_protocols'},
    'session_store': {'cow_aead', 'vault_custody'},
}
RESULT = re.compile(r'\[fuzz-long\] target=(\w+) seed=(0x[0-9a-f]+) iters=(\d+) elapsed=([\d.]+)s')


def record(event, **fields):
    print(json.dumps(dict(utc=datetime.now(timezone.utc).isoformat(), event=event, **fields)),
          flush=True)


class Interrupted(Exception):
    """A stop request (host shutdown, service stop, Ctrl-C) ended the run early."""


def _stop(signum, _frame):
    raise Interrupted(signal.Signals(signum).name)


def verdict(lines):
    """Classify a JSONL soak log. Only a final `complete` matching `start` passes."""
    start = None
    done = 0
    total = 0
    terminal = None
    for raw in lines:
        raw = raw.strip()
        if not raw:
            continue
        try:
            obj = json.loads(raw)
        except json.JSONDecodeError:
            return dict(status='invalid', reason='malformed line')
        if not isinstance(obj, dict):
            return dict(status='invalid', reason='malformed line')
        event = obj.get('event')
        if terminal is not None:
            return dict(status='invalid', reason='record after terminal event')
        if event == 'start':
            if start is not None:
                return dict(status='invalid', reason='duplicate start')
            start = obj
        elif start is None:
            return dict(status='invalid', reason='record before start')
        elif event == 'round_complete':
            if obj.get('round') != done + 1:
                return dict(status='invalid', reason='round out of order')
            done = obj['round']
            total = int(obj.get('cumulative_iterations', 0))
        elif event in ('complete', 'failed', 'interrupted'):
            terminal = obj
    if start is None:
        return dict(status='invalid', reason='missing start')
    target = int(start.get('rounds', 0))
    out = dict(rounds_target=target, rounds_completed=done, iterations=total,
               started_utc=start.get('utc'))
    if terminal is None:
        out['status'] = 'incomplete'
    elif terminal['event'] == 'complete':
        ok = done == target and terminal.get('rounds') == target \
            and terminal.get('iterations') == total and target > 0
        out['status'] = 'complete' if ok else 'invalid'
    else:
        out['status'] = terminal['event']
    if terminal is not None:
        out['ended_utc'] = terminal.get('utc')
    return out


def prepare(stack):
    # Build only once. Keep the same files open across all rounds, even if
    # another offline build subsequently replaces a directory entry.
    build = subprocess.run(
        ['cargo', 'test', '--release', '--offline', '--locked', '--workspace',
         '--no-run', '-j1', '--message-format=json'],
        cwd=ROOT, stdout=subprocess.PIPE, timeout=180, check=True,
    )
    programs = {}
    for line in build.stdout.splitlines():
        obj = json.loads(line)
        name = obj.get('target', {}).get('name')
        if name not in EXPECTED or not obj.get('executable'):
            continue
        path = Path(obj['executable']).resolve(strict=True)
        if not path.is_relative_to(ROOT / 'target/release') or name in programs:
            raise RuntimeError('unexpected test executable')
        f = stack.enter_context(path.open('rb'))
        programs[name] = f
        record('binary', name=name, sha256=hashlib.file_digest(f, 'sha256').hexdigest())
    if programs.keys() != EXPECTED.keys():
        raise RuntimeError('incomplete regression binaries')
    return programs


def parse_results(name, output, seconds):
    rows = RESULT.findall(output)
    if len(rows) != len(EXPECTED[name]) or {r[0] for r in rows} != EXPECTED[name]:
        raise RuntimeError('incomplete or duplicate test output')
    if any(int(r[2]) <= 0 or float(r[3]) < seconds / 10 for r in rows):
        raise RuntimeError('incomplete test budget')
    if f'test result: ok. {len(rows)} passed; 0 failed;' not in output:
        raise RuntimeError('test summary missing')
    return [dict(target=t, seed=s, iterations=int(i), elapsed_s=float(e)) for t, s, i, e in rows]


def run(rounds, seconds):
    record('start', rounds=rounds, seconds_per_round=seconds)
    with ExitStack() as stack:
        programs = prepare(stack)
        started = time.monotonic()
        total = 0
        for n in range(1, rounds + 1):
            for name in EXPECTED:
                fd = programs[name].fileno()
                result = subprocess.run(
                    [f'/proc/self/fd/{fd}', 'fuzz_long_', '--ignored', '--test-threads=1', '--nocapture'],
                    pass_fds=(fd,), stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                    stderr=subprocess.STDOUT, text=True, cwd=ROOT, timeout=seconds + 60,
                    env={'MY_VM_FUZZ_SECS': str(seconds), 'LANG': 'C.UTF-8'},
                )
                if result.returncode:
                    record('test_error', suite=name, round=n, output=result.stdout[-4096:])
                    raise RuntimeError('test process failed')
                rows = parse_results(name, result.stdout, seconds)
                total += sum(r['iterations'] for r in rows)
                record('suite', round=n, suite=name, results=rows)
            record('round_complete', round=n, cumulative_iterations=total)
        record('complete', rounds=rounds, iterations=total, elapsed_s=round(time.monotonic()-started, 2))


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--day', action='store_true', help='288 rounds of 300 seconds')
    parser.add_argument('--verdict', metavar='LOG', type=Path,
                        help='classify an existing JSONL log and exit (0 only if complete)')
    args = parser.parse_args()
    if args.verdict:
        with args.verdict.open(encoding='utf-8') as f:
            result = verdict(f)
        print(json.dumps(result, ensure_ascii=False))
        sys.exit(0 if result['status'] == 'complete' else 1)
    signal.signal(signal.SIGTERM, _stop)
    signal.signal(signal.SIGINT, _stop)
    signal.signal(signal.SIGHUP, _stop)
    try:
        run(288, 300) if args.day else run(1, 10)
    except Interrupted as exc:
        # Leave an explicit terminal record so a stopped run is never read as in progress.
        record('interrupted', signal=str(exc))
        sys.exit(130)
    except Exception as exc:
        record('failed', error=str(exc))
        raise
