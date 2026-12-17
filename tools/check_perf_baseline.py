"""PERF-01 repeatable memory, artifact-size, and latency regression baseline.

Runs sequential single-VM sessions (never concurrent), verifies strict worker peak
memory budgets, drift bounds, artifact sizes, and zero leftover scopes/sessions.
"""
import json
import time
from pathlib import Path

from analysis import ROOT, VM, Session
from check_mock_net import check_scopes_clean

OUT = ROOT / 'docs/evidence/perf-baseline.json'
SCRIPT = b'#!/bin/sh\nexit 0\n'

BUDGETS = {
    'offline_cli_peak_bytes': 22 * 1024 * 1024,
    'offline_cli_drift_bytes': 2 * 1024 * 1024,
    'mock_net_cli_peak_bytes': 26 * 1024 * 1024,
    'vmctl_max_bytes': 900 * 1024,
    'download_image_max_bytes': 1536 * 1024,
}


def bench(runs: int, *, mock_net: bool) -> dict:
    peaks = []
    durations_ms = []
    for _ in range(runs):
        t0 = time.monotonic_ns()
        res = Session(data=SCRIPT, mock_net=mock_net).finish()
        dt_ms = (time.monotonic_ns() - t0) // 1_000_000
        assert res['status'] == 'complete', res
        assert res['host']['disposal'] == 'confirmed', res
        assert res['guest']['exit_code'] == 0, res
        peaks.append(res['host']['worker_peak_bytes'])
        durations_ms.append(dt_ms)
        check_scopes_clean()
    return {
        'runs': runs,
        'worker_peak_bytes': peaks,
        'max_peak_bytes': max(peaks),
        'drift_bytes': max(peaks) - min(peaks),
        'durations_ms': durations_ms,
        'max_duration_ms': max(durations_ms),
    }


def main():
    if not __debug__:
        raise RuntimeError('assertions required')
    check_scopes_clean()

    offline = bench(3, mock_net=False)
    assert offline['max_peak_bytes'] <= BUDGETS['offline_cli_peak_bytes'], offline
    assert offline['drift_bytes'] <= BUDGETS['offline_cli_drift_bytes'], offline

    mock_net = bench(2, mock_net=True)
    assert mock_net['max_peak_bytes'] <= BUDGETS['mock_net_cli_peak_bytes'], mock_net

    vmctl_bytes = VM.stat().st_size
    dl_img = ROOT / 'guest/minimal-linux/artifacts/download.cpio.xz'
    dl_bytes = dl_img.stat().st_size
    assert vmctl_bytes <= BUDGETS['vmctl_max_bytes'], vmctl_bytes
    assert dl_bytes <= BUDGETS['download_image_max_bytes'], dl_bytes

    check_scopes_clean()
    report = {
        'budgets': BUDGETS,
        'offline_cli': offline,
        'mock_net_cli': mock_net,
        'artifacts': {
            'vmctl_bytes': vmctl_bytes,
            'download_cpio_xz_bytes': dl_bytes,
        },
        'remaining_sessions': 0,
        'remaining_vm_scopes': 0,
        'passed': True,
    }
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text(json.dumps(report, indent=2, sort_keys=True) + '\n')
    print(json.dumps(report, indent=2, sort_keys=True))


if __name__ == '__main__':
    main()
