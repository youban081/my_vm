"""G5: download VM image = verified analysis initramfs + in-guest TLS client + CA bundle.

The offline analysis image is not changed. This reads analysis.cpio.xz, checks it against the
pinned hash, replaces only /init with the same source built with a 64 KiB + 32 B output limit (the
result channel must carry a whole download body), adds the client and CA bundle, and writes a
new deterministic download.cpio.xz plus crates/backend-kvm/src/download_hash.rs.

Inputs come from tools/prepare_guest_tls.py (verified Mbed TLS static libraries and the
Mozilla CA bundle). The client is project code compiled here; nothing downloaded is run.
"""
import hashlib
import json
import lzma
import re
import stat
import subprocess

from prepare_guest import ROOT, newc, sha256

ART = ROOT / 'guest/minimal-linux/artifacts'
TLS = ROOT / '.cache/guest-tls-root'
LIB = TLS / 'usr/lib/x86_64-linux-gnu'
NET_RAM_MIB = 24
FLAGS = ['-std=c23', '-Os', '-s', '-fstack-protector-strong', '-D_FORTIFY_SOURCE=3',
         '-ffunction-sections', '-fdata-sections', '-Wall', '-Wextra', '-Werror',
         '-Wconversion', '-Wshadow', '-Wformat=2',
         '-Wl,-z,relro,-z,now,--build-id=none,--gc-sections']
# Same flags as tools/prepare_analysis.py uses for the analysis init.
INIT_FLAGS = ['-std=c23', '-Os', '-s', '-fstack-protector-strong', '-D_FORTIFY_SOURCE=3',
              '-Wall', '-Wextra', '-Werror', '-Wconversion', '-Wshadow', '-Wformat=2',
              '-Wl,-z,relro,-z,now,--build-id=none']


def pinned(name):
    text = (ROOT / 'crates/backend-kvm/src/analysis_hash.rs').read_text()
    return re.search(rf'{name}: &str = "([0-9a-f]{{64}})"', text).group(1)


def entries(archive):
    """Parse a deterministic newc archive written by prepare_guest.newc."""
    out, pos = [], 0
    while True:
        head = archive[pos:pos + 110]
        if head[:6] != b'070701':
            raise RuntimeError('unexpected cpio header')
        field = [int(head[6 + 8 * i:14 + 8 * i], 16) for i in range(13)]
        mode, size, major, minor, namesize = field[1], field[6], field[9], field[10], field[11]
        name = archive[pos + 110:pos + 110 + namesize - 1].decode('ascii')
        data = pos + 110 + namesize
        data += -data % 4
        if name == 'TRAILER!!!':
            return out
        out.append((name, mode, archive[data:data + size], major, minor))
        pos = data + size
        pos += -pos % 4


def main():
    base = (ART / 'analysis.cpio.xz').read_bytes()
    if sha256(base) != pinned('ANALYSIS_SHA256'):
        raise RuntimeError('analysis image does not match the pinned hash')
    supply = json.loads((ROOT / 'docs/evidence/guest-tls-supply.json').read_text())
    bundle = (TLS / 'ca-bundle.pem').read_bytes()
    if hashlib.sha256(bundle).hexdigest() != supply['ca_bundle']['sha256']:
        raise RuntimeError('CA bundle does not match the recorded hash')
    client = ROOT / '.cache/tls-fetch'
    subprocess.run(['/usr/bin/gcc', *FLAGS, '-I', str(TLS / 'usr/include'),
                    str(ROOT / 'guest/apps/tls-probe.c'), '-o', str(client),
                    str(LIB / 'libmbedtls.a'), str(LIB / 'libmbedx509.a'),
                    str(LIB / 'libmbedcrypto.a')], check=True)
    binary = client.read_bytes()
    init = ROOT / '.cache/download-init'
    subprocess.run(['/usr/bin/gcc', *INIT_FLAGS, '-DOUTPUT_MAX=65568U',
                    str(ROOT / 'guest/analysis/init.c'), '-o', str(init)], check=True)
    init_bytes = init.read_bytes()
    raw = lzma.decompress(base)
    files = entries(raw)
    if newc(files) != raw:
        raise RuntimeError('analysis archive did not round-trip')
    if [e[0] for e in files].count('init') != 1:
        raise RuntimeError('analysis image must hold exactly one init')
    files = [(n, m, init_bytes if n == 'init' else c, a, b) for n, m, c, a, b in files]
    files += [
        ('etc/ssl', stat.S_IFDIR | 0o755, b'', 0, 0),
        ('etc/ssl/my_vm-ca-bundle.pem', stat.S_IFREG | 0o444, bundle, 0, 0),
        ('usr/bin/tls-fetch', stat.S_IFREG | 0o555, binary, 0, 0),
    ]
    payload = lzma.compress(newc(files), check=lzma.CHECK_CRC32, filters=[
        {'id': lzma.FILTER_X86}, {'id': lzma.FILTER_LZMA2, 'dict_size': 128 * 1024,
                                 'preset': 9 | lzma.PRESET_EXTREME}])
    kernel = (ART / 'vmlinuz-net').read_bytes()
    if sha256(kernel) != pinned('NET_KERNEL_SHA256'):
        raise RuntimeError('mock-net kernel does not match the pinned hash')
    init_size = int.from_bytes(kernel[0x260:0x264], 'little')
    if 2 * 1024**2 + init_size + len(payload) + 4096 >= NET_RAM_MIB * 1024**2:
        raise RuntimeError('download RAM layout exceeded')
    (ART / 'download.cpio.xz').write_bytes(payload)
    (ROOT / 'crates/backend-kvm/src/download_hash.rs').write_text(
        f'pub const DOWNLOAD_SHA256: &str = "{sha256(payload)}";\n')
    manifest = dict(download_sha256=sha256(payload), download_bytes=len(payload),
                    base_analysis_sha256=sha256(base), client_sha256=sha256(binary),
                    client_bytes=len(binary), ca_bundle_sha256=sha256(bundle),
                    init_sha256=sha256(init_bytes), init_output_max=65568,
                    mbedtls=[p['Version'] for p in supply['packages']
                             if p['Package'] == 'libmbedtls-dev'][0], flags=FLAGS)
    (ROOT / 'docs/evidence/download-image.json').write_text(json.dumps(manifest, indent=2) + '\n')
    print(json.dumps(manifest))


if __name__ == '__main__':
    main()
