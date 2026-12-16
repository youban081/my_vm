"""Repeatable single-VM hardware checks. Requires an idle development workspace."""
import fcntl
import hashlib
import json
import subprocess
import sys
import time
from analysis import ROOT, VM, REPORTS, metadata

evidence = ROOT / 'docs/evidence' / 'apps'
state = ROOT / '.state/stage3'


def clean():
    assert not list((state/'sessions').iterdir()), 'unfinished sessions'
    start = time.monotonic()
    while True:
        scopes = subprocess.check_output(['/usr/bin/systemctl', '--user', 'list-units', '--plain', '--no-legend',
                                          '--all', 'vm-control-*.scope', 'vm-worker-*.scope',
                                          'vm-netsim-*.scope', 'vm-egress-*.scope'], timeout=5)
        elapsed = time.monotonic()-start
        if not scopes.strip():
            return round(elapsed*1000)
        if elapsed >= 2:
            raise RuntimeError(f'VM scope remains: {scopes!r}')
        time.sleep(.05)


def main():
    evidence.mkdir(exist_ok=True)
    m = metadata()
    assert sys.flags.optimize == 0
    base = state/'linux-ext2-v1.img'
    if not base.exists():
        subprocess.run([VM, 'secure-demo'], check=True, timeout=20)
    before = hashlib.sha256(base.read_bytes()).hexdigest()
    from prepare_ext2 import EXPECTED
    assert before == EXPECTED
    clean()
    # Hold the manager lock ourselves. A rejected launch must not start a VM.
    with (state/'manager.lock').open('rb') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        result = subprocess.run([VM, 'secure-analyze'], capture_output=True, timeout=10)
        assert result.returncode == 1 and b'A4_VALID' not in result.stderr and not result.stdout
    lock_cleanup_ms = clean()
    summary = []
    for attempt in range(10):
        out = subprocess.check_output([sys.executable, ROOT/'tools/analysis.py', '--json'], timeout=40)
        report = json.loads(out)
        host = report['host']
        assert report['image']['initrd_sha256'] == m['initrd_sha256']
        assert report['input']['sha256'] == m['probe_sha256']
        assert report['status'] == 'complete' and host['disposal'] == 'confirmed'
        assert host['disk']['probe_readback'] and host['disk']['distinct_blocks'] >= 3
        assert host['disk']['writes'] == host['disk']['authenticated_writes'] > 1
        assert host['display']['frames'] == 3 and host['display']['click_feedback'] and host['display']['key_feedback']
        assert 'whiteout' in report['guest']['filesystem']['checks']
        assert len(report['guest']['events']) == 10 and report['guest']['missing_expected_events'] == 0
        assert host['worker_peak_bytes'] <= host['worker_max_mib']*1024**2
        assert (REPORTS / (report['recorded_utc']+'.json')).read_bytes() == out
        assert hashlib.sha256(base.read_bytes()).hexdigest() == before
        cleanup_ms = clean()
        summary.append(dict(guest_mib=host['guest_mib'], disk=host['disk'], display=host['display'], scope_check_ms=cleanup_ms, attempt=attempt+1, elapsed_ms=host['elapsed_ms'],
                            worker_peak_bytes=host['worker_peak_bytes'], events=10,
                            disposal=host['disposal'], remaining_scopes=0, pending_sessions=0))
    (evidence/'modes-probe-report.json').write_bytes(out)
    files = [VM, ROOT/'guest/minimal-linux/artifacts/vmlinuz-disk', ROOT/'guest/minimal-linux/artifacts/analysis.cpio.xz',
             ROOT/'tools/analysis.py', ROOT/'tools/analysis_gui.py', ROOT/'tools/folder_gui.py', ROOT/'tools/vault.py',
             ROOT/'tools/apps.py', ROOT/'tools/app_gui.py', *sorted((ROOT/'guest/apps').glob('*.sh'))]
    results = dict(runs=summary, lock_cleanup_ms=lock_cleanup_ms, lock_contention_rejected=True, ext2_base_unchanged=True, base_sha256=before,
                   files=[dict(name=str(p.relative_to(ROOT)), size=p.stat().st_size,
                               sha256=hashlib.sha256(p.read_bytes()).hexdigest()) for p in files])
    (evidence/'modes-hardware.json').write_text(json.dumps(results, indent=2)+'\n')
    print(json.dumps(results, indent=2))


if __name__ == '__main__':
    main()
