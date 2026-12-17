"""G1 for in-guest TLS: pin Mbed TLS static libraries and Mozilla CA certificates.

Reuses the signed Ubuntu index chain of prepare_gui_packages (InRelease signature ->
Packages hash -> package hash and size). Only data members are extracted; maintainer
scripts are never run. Nothing here executes downloaded code.

Python is used only because the verified index, download and extraction helpers already
exist here; the guest TLS client itself is C23 (guest/apps/tls-probe.c).
"""
from pathlib import Path
import hashlib
import io
import json
import subprocess
import tarfile
import urllib.request

from prepare_gui_packages import ROOT, indexes, sha

CACHE = ROOT / '.cache/guest-tls-packages'
OUT = ROOT / '.cache/guest-tls-root'
PIN = ROOT / 'config/guest-tls-ubuntu.json'
EVIDENCE = ROOT / 'docs/evidence/guest-tls-supply.json'
# Static archives and headers come from -dev; the shared-library packages are not needed.
PACKAGES = ('libmbedtls-dev', 'ca-certificates')
KEEP = ('usr/include/mbedtls/', 'usr/include/psa/', 'usr/lib/x86_64-linux-gnu/libmbed',
        'usr/share/ca-certificates/mozilla/', 'usr/share/doc/libmbedtls-dev/copyright',
        'usr/share/doc/ca-certificates/copyright')
FIELDS = ('Package', 'Version', 'Filename', 'SHA256', 'Size', 'suite')


def fetch(pin):
    name = pin['Filename']
    if not name.startswith('pool/') or '..' in Path(name).parts:
        raise ValueError('path')
    url = 'https://archive.ubuntu.com/ubuntu/' + name
    path = CACHE / Path(name).name
    if not path.exists():
        with urllib.request.urlopen(urllib.request.Request(url), timeout=45) as f:
            if f.geturl() != url:
                raise ValueError('redirect')
            data = f.read(int(pin['Size']) + 1)
        if len(data) != int(pin['Size']) or sha(data) != pin['SHA256']:
            raise ValueError('download')
        path.write_bytes(data)
    data = path.read_bytes()
    if len(data) != int(pin['Size']) or sha(data) != pin['SHA256']:
        raise ValueError('cache')
    return path, url


def extract(path):
    blob = subprocess.run(['dpkg-deb', '--fsys-tarfile', str(path)],
                          capture_output=True, check=True).stdout
    kept = []
    with tarfile.open(fileobj=io.BytesIO(blob)) as tar:
        for m in tar:
            name = m.name.removeprefix('./')
            if name.startswith('/') or '..' in Path(name).parts:
                raise ValueError('archive path')
            if not m.isfile() or not name.startswith(KEEP):
                continue
            if m.size > 16 * 1024 * 1024:
                raise ValueError('member size')
            dest = OUT / name
            if any(p.is_symlink() for p in [dest, *dest.parents] if p != OUT.parent):
                raise ValueError('symlink in output path')
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_bytes(tar.extractfile(m).read())
            dest.chmod(0o644)
            kept.append(name)
    return kept


def ca_bundle():
    """Concatenate the Mozilla certificates in sorted order (deterministic)."""
    certs = sorted((OUT / 'usr/share/ca-certificates/mozilla').glob('*.crt'))
    if len(certs) < 50:
        raise ValueError('too few CA certificates')
    bundle = b''.join(c.read_bytes().rstrip(b'\n') + b'\n' for c in certs)
    (OUT / 'ca-bundle.pem').write_bytes(bundle)
    return len(certs), hashlib.sha256(bundle).hexdigest(), len(bundle)


def main():
    CACHE.mkdir(parents=True, exist_ok=True)
    OUT.mkdir(parents=True, exist_ok=True)
    records, proof = indexes(set(PACKAGES))
    if not PIN.exists():
        PIN.write_text(json.dumps([{k: records[p][k] for k in FIELDS} for p in PACKAGES],
                                  indent=2) + '\n')
    results = []
    for pin in json.loads(PIN.read_text()):
        r = records[pin['Package']]
        if any(r[k] != pin[k] for k in pin):
            raise ValueError('pin changed')
        path, url = fetch(pin)
        kept = extract(path)
        print(pin['Package'], pin['Version'], 'verified,', len(kept), 'files kept', flush=True)
        results.append(dict(**pin, url=url, files_kept=len(kept)))
    count, digest, size = ca_bundle()
    print('CA bundle:', count, 'certificates', size, 'bytes sha256', digest, flush=True)
    EVIDENCE.write_text(json.dumps(dict(
        metadata=proof, packages=results,
        ca_bundle=dict(certificates=count, bytes=size, sha256=digest),
    ), indent=2) + '\n')


if __name__ == '__main__':
    main()
