"""G1 for in-guest TLS: pin upstream Mbed TLS 3.6.6 (CVE-2026-25835 fix) and Ubuntu Mozilla CA bundle.

- Mbed TLS 3.6.6 is downloaded from the official GitHub release archive, verified against
  its pinned SHA-256 before extraction, and compiled statically with hardened flags.
- Mozilla CA certificates come from the signed Ubuntu ca-certificates package via the
  InRelease GPG signature -> Packages hash -> .deb SHA-256 chain.
"""
from pathlib import Path
import hashlib
import io
import json
import os
import shutil
import subprocess
import tarfile
import urllib.request

from prepare_gui_packages import ROOT, indexes, sha

CACHE = ROOT / '.cache/guest-tls-packages'
SRC_CACHE = ROOT / '.cache/guest-tls-src'
OUT = ROOT / '.cache/guest-tls-root'
PIN = ROOT / 'config/guest-tls-ubuntu.json'
UPSTREAM_PIN = ROOT / 'config/guest-tls-upstream.json'
EVIDENCE = ROOT / 'docs/evidence/guest-tls-supply.json'
PACKAGES = ('ca-certificates',)
KEEP = ('usr/share/ca-certificates/mozilla/', 'usr/share/doc/ca-certificates/copyright')
FIELDS = ('Package', 'Version', 'Filename', 'SHA256', 'Size', 'suite')
BUILD_CFLAGS = '-Os -fstack-protector-strong -D_FORTIFY_SOURCE=3 -ffunction-sections -fdata-sections'


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open('rb') as f:
        for chunk in iter(lambda: f.read(65536), b''):
            h.update(chunk)
    return h.hexdigest()


def fetch_ubuntu(pin):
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


def extract_deb(path):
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


def prepare_upstream_mbedtls():
    pin = json.loads(UPSTREAM_PIN.read_text())
    archive_path = CACHE / pin['archive']
    if not archive_path.exists():
        req = urllib.request.Request(pin['url'], headers={'User-Agent': 'my_vm-supply-chain/1'})
        with urllib.request.urlopen(req, timeout=90) as resp:
            data = resp.read(64 * 1024 * 1024)
        if sha(data) != pin['sha256']:
            raise ValueError('mbedtls upstream sha256 mismatch')
        archive_path.write_bytes(data)
    if sha256_file(archive_path) != pin['sha256']:
        raise ValueError('mbedtls cached sha256 mismatch')

    prefix = f"mbedtls-{pin['version']}"
    src_dir = SRC_CACHE / prefix
    if src_dir.exists():
        shutil.rmtree(src_dir)
    SRC_CACHE.mkdir(parents=True, exist_ok=True)
    with tarfile.open(archive_path, 'r:bz2') as tar:
        for m in tar:
            if m.name.startswith('/') or '..' in Path(m.name).parts:
                raise ValueError('unsafe tar path')
            if not (m.name == prefix or m.name.startswith(prefix + '/')):
                raise ValueError('unexpected tar root: ' + m.name)
            if m.issym() or m.islnk() or m.isdev():
                raise ValueError('disallowed tar member type: ' + m.name)
        tar.extractall(SRC_CACHE, filter='data')

    jobs = str(min(4, os.cpu_count() or 1))
    env = {'PATH': '/usr/bin:/bin', 'CC': '/usr/bin/gcc', 'AR': '/usr/bin/ar'}
    subprocess.run(
        ['/usr/bin/make', '-C', str(src_dir / 'library'), f'-j{jobs}',
         f'CFLAGS={BUILD_CFLAGS}', 'static'],
        env=env,
        check=True,
    )

    inc_dest = OUT / 'usr/include'
    lib_dest = OUT / 'usr/lib/x86_64-linux-gnu'
    doc_dest = OUT / 'usr/share/doc/mbedtls'
    for sub in (inc_dest / 'mbedtls', inc_dest / 'psa', lib_dest, doc_dest):
        if sub.exists():
            shutil.rmtree(sub)
        sub.mkdir(parents=True, exist_ok=True)

    shutil.copytree(src_dir / 'include/mbedtls', inc_dest / 'mbedtls', dirs_exist_ok=True)
    shutil.copytree(src_dir / 'include/psa', inc_dest / 'psa', dirs_exist_ok=True)
    lib_hashes = {}
    for lib_name in ('libmbedtls.a', 'libmbedx509.a', 'libmbedcrypto.a'):
        src_lib = src_dir / 'library' / lib_name
        dst_lib = lib_dest / lib_name
        shutil.copy2(src_lib, dst_lib)
        lib_hashes[lib_name] = sha256_file(dst_lib)
    shutil.copy2(src_dir / 'LICENSE', doc_dest / 'LICENSE')
    print(f"mbedtls {pin['version']} verified and compiled statically", flush=True)
    return dict(
        **pin,
        bytes=archive_path.stat().st_size,
        cflags=BUILD_CFLAGS,
        static_libs=lib_hashes,
    )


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
    results = []
    for pin in json.loads(PIN.read_text()):
        r = records[pin['Package']]
        if any(r[k] != pin[k] for k in pin):
            raise ValueError('pin changed')
        path, url = fetch_ubuntu(pin)
        kept = extract_deb(path)
        print(pin['Package'], pin['Version'], 'verified,', len(kept), 'files kept', flush=True)
        results.append(dict(**pin, url=url, files_kept=len(kept)))
    upstream_mbedtls = prepare_upstream_mbedtls()
    count, digest, size = ca_bundle()
    print('CA bundle:', count, 'certificates', size, 'bytes sha256', digest, flush=True)
    EVIDENCE.write_text(json.dumps(dict(
        metadata=proof,
        packages=results,
        upstream_mbedtls=upstream_mbedtls,
        ca_bundle=dict(certificates=count, bytes=size, sha256=digest),
    ), indent=2) + '\n')


if __name__ == '__main__':
    main()
