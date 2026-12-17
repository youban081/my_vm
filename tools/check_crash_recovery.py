"""Crash, power-loss orphan, quarantine, and vault partial-write recovery tests."""
import hashlib
import json
import os
from pathlib import Path
import secrets
import socket
import subprocess
import tempfile

from analysis import ROOT, VM, Session
from check_analysis import clean, state
from prepare_ext2 import EXPECTED
from vault import Vault

EVIDENCE = ROOT / 'docs/evidence/release'


def all_scopes():
    return subprocess.check_output(
        ['/usr/bin/systemctl', '--user', 'list-units', '--plain', '--no-legend',
         '--all', 'vm-control-*.scope', 'vm-worker-*.scope', 'vm-netsim-*.scope', 'vm-egress-*.scope'],
        timeout=5,
    ).decode().strip()


def main():
    if not __debug__:
        raise RuntimeError('enable assertions')
    EVIDENCE.mkdir(parents=True, exist_ok=True)
    clean()
    assert not all_scopes()
    base = state / 'linux-ext2-v1.img'
    assert hashlib.sha256(base.read_bytes()).hexdigest() == EXPECTED

    # 1. Real controller crash (simulated sudden power loss / SIGKILL)
    crash = subprocess.run([VM, 'secure-selftest'], capture_output=True, text=True, timeout=60)
    assert crash.returncode == 0 and 'PASS: manager-crash' in crash.stdout, crash
    clean()
    assert not all_scopes()

    # 2. Simulated power-loss leftover orphan session directory (corrupted/incomplete)
    orphan_id = secrets.token_hex(16)
    orphan_dir = state / 'sessions' / orphan_id
    orphan_dir.mkdir(mode=0o700)
    (orphan_dir / 'overlay.cow').write_bytes(b'\xde\xad\xbe\xef' * 32)
    os.chmod(orphan_dir / 'overlay.cow', 0o600)
    try:
        # Every launch mode must Fail-Closed while an orphan session exists.
        blocked_modes = []
        for mode in ('secure-demo', 'secure-analyze'):
            r = subprocess.run([VM, mode], capture_output=True, text=True, timeout=10)
            assert r.returncode != 0 and 'recovery required' in r.stderr, (mode, r)
            blocked_modes.append(mode)
        for mode in ('secure-gui', 'secure-wine', 'secure-wow',
                     'secure-fetch-sim', 'secure-fetch-vpn', 'secure-fetch-url'):
            parent_sock, child_sock = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
            try:
                r = subprocess.run([VM, mode], stdin=child_sock, capture_output=True, text=True, timeout=10)
            finally:
                parent_sock.close()
                child_sock.close()
            assert r.returncode != 0 and 'recovery required' in r.stderr, (mode, r)
            blocked_modes.append(mode)
        r_file = Session(data=b'#!/bin/sh\nexit 0\n').finish()
        assert r_file['status'] == 'incomplete' and r_file['host']['disposal'] == 'unknown'
        blocked_modes.append('secure-file')

        # Explicit recovery must retire the orphan and unlock clean relaunch.
        rec = subprocess.run([VM, 'secure-recover'], capture_output=True, text=True, timeout=15)
        assert rec.returncode == 0 and '1 orphan sessions retired' in rec.stdout, rec
        assert not orphan_dir.exists()
    finally:
        if orphan_dir.exists():
            for p in orphan_dir.iterdir():
                p.unlink(missing_ok=True)
            orphan_dir.rmdir()

    # 3. Verify clean relaunch after orphan recovery
    relaunch = Session(data=b'#!/bin/sh\nexit 0\n').finish()
    assert relaunch['status'] == 'complete' and relaunch['host']['disposal'] == 'confirmed'
    clean()
    assert not all_scopes()

    # 4. Vault crash recovery: stray .new-* temp file must not corrupt committed catalog
    with tempfile.TemporaryDirectory() as tmp:
        vdir = Path(tmp) / 'private'
        v = Vault(vdir)
        pw = secrets.token_urlsafe(24)
        v.unlock(pw, create=True)
        v.save_note('keep.txt', 'committed-before-power-loss')
        v.lock()
        # Simulate crash leaving behind an uncommitted temporary catalog file
        stray = vdir / ('.new-' + secrets.token_hex(16))
        stray.write_bytes(b'corrupted-partial-catalog')
        os.chmod(stray, 0o600)
        v.unlock(pw)
        assert v.read_small('keep.txt') == b'committed-before-power-loss'
        v.save_note('after.txt', 'clean-write-after-recovery')
        v.lock()
        v.unlock(pw)
        assert v.read_small('after.txt') == b'clean-write-after-recovery'
        # 5. Vault custody SIGKILL must fail-closed without corrupting vault on disk.
        custody_pid = v.custody.pid
        os.kill(custody_pid, 9)
        v.custody.proc.wait(timeout=2)
        try:
            v.read_small('after.txt')
            raise AssertionError('expected fail-closed after custody SIGKILL')
        except (OSError, ValueError):
            pass
        v.lock()
        v.unlock(pw)
        assert v.read_small('after.txt') == b'clean-write-after-recovery'
        v.lock()

    assert hashlib.sha256(base.read_bytes()).hexdigest() == EXPECTED
    summary = dict(
        secure_selftest_passed=True,
        orphan_session_fail_closed_modes=blocked_modes,
        orphan_retired_and_relaunched=True,
        vault_partial_temp_recovery=True,
        vault_custody_sigkill_fail_closed=True,
        remaining_scopes=0,
        pending_sessions=0,
        ext2_base_unchanged=True,
    )
    (EVIDENCE / 'crash-recovery.json').write_text(json.dumps(summary, indent=2) + '\n')
    print(json.dumps(summary, indent=2))


if __name__ == '__main__':
    main()
