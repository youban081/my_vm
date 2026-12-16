"""Compare Python and worker peaks using the same two offline KVM runs."""
import json
from pathlib import Path
import secrets
import struct
import tempfile

from apps import ENTRY, load
from check_analysis import clean
from check_vault_memory import memory
from check_wow import make, run
from vault import Vault
import wine_app


def measure():
    if not __debug__:
        raise RuntimeError('assertions required')
    clean()
    routes = Path('/proc/net/route').read_bytes()
    dns = Path('/etc/resolv.conf').read_bytes()
    peaks = {}
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        exe, dll, cfg = make(root)
        with exe.open('ab') as f:
            f.truncate(wine_app.WOW_CODE)
        cfg.write_bytes(struct.pack('<I', 326539))
        pad = root / 'bigdata.bin'
        overhead = ENTRY.size + len(b'drive_c/')
        for p in (dll, cfg, pad):
            overhead += ENTRY.size + len(b'drive_c/') + len(p.name.encode())
        with pad.open('wb') as f:
            f.truncate(wine_app.WOW_COMPANIONS - overhead - dll.stat().st_size - cfg.stat().st_size)
        vault = Vault(root / 'private')
        pw = secrets.token_urlsafe(24)
        vault.unlock(pw, create=True)
        try:
            peaks['unlocked'] = memory('VmHWM')
            wine_app.install_files(vault, [exe, dll, cfg, pad], wow=True)
            peaks['installed'] = memory('VmHWM')
            rows = []
            for index, case in enumerate(('launch', 'reopen')):
                rows.append(run(vault, exe.name, case))
                peaks[case] = memory('VmHWM')
                vault.lock()
                vault.unlock(pw)
                saved = load(vault, exe.name)[1]
                assert len(saved) > wine_app.WOW_COMPANIONS
                assert b'config32.dat' + struct.pack('<I', 326541 + index) in saved
                assert b'bigdata.bin' in saved
                del saved
        finally:
            vault.lock()
    clean()
    assert routes == Path('/proc/net/route').read_bytes() and dns == Path('/etc/resolv.conf').read_bytes()
    print(json.dumps(dict(python_cumulative_peak_kib=peaks, final_peak_kib=memory('VmHWM'),
                          worker_peaks_bytes=[r['peak'] for r in rows], saved_verified=True,
                          route_dns_unchanged=True), indent=2))


if __name__ == '__main__':
    measure()
