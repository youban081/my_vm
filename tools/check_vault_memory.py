"""Measure vault I/O in a fresh process using only synthetic data."""
import hashlib
import json
from pathlib import Path
import secrets
import tempfile
import time
from vault import Vault, CHUNK


def memory(field, pid='self'):
    rows = Path(f'/proc/{pid}/status').read_text().splitlines()
    return next(int(row.split()[1]) for row in rows if row.startswith(field+':'))


def digest(path):
    with path.open('rb') as file:
        return hashlib.file_digest(file,'sha256').hexdigest()


def measure():
    password = secrets.token_urlsafe(24)
    with tempfile.TemporaryDirectory() as d:
        root=Path(d)
        src=root/'fixture'
        dest=root/'export'
        started=memory('VmRSS')
        block=secrets.token_bytes(CHUNK)
        with src.open('wb') as file:
            for _ in range(512):
                file.write(block)
        vault=Vault(root/'folder')
        t=time.monotonic()
        vault.unlock(password,create=True)
        created=time.monotonic()
        initial_peak=memory('VmHWM')
        vault.add(src)
        # Read the running Rust process after exec. Child rusage can also
        # count the forked Python address space before exec.
        import_peak=memory('VmHWM', vault.custody.pid)
        vault.lock()
        imported=time.monotonic()
        vault.unlock(password)
        vault.export(src.name,dest)
        export_peak=memory('VmHWM', vault.custody.pid)
        vault.lock()
        finished=time.monotonic()
        if min(import_peak, export_peak) <= 0:
            raise RuntimeError('missing custody process memory measurement')
        if digest(src)!=digest(dest):
            raise RuntimeError('round trip failed')
        print(json.dumps(dict(file_bytes=src.stat().st_size,chunk_bytes=CHUNK,hash_equal=True,
            process_initial_rss_kib=started,after_creation_peak_kib=initial_peak,peak_kib=memory('VmHWM'),
            custody_import_peak_kib=import_peak,custody_export_peak_kib=export_peak,
            encrypted_bytes=sum(p.stat().st_size for p in vault.path.iterdir()),
            create_ms=round((created-t)*1000),import_lock_ms=round((imported-created)*1000),
            unlock_export_lock_ms=round((finished-imported)*1000)),indent=2))


if __name__=='__main__':
    measure()
