"""Build a separate small Ubuntu userspace. Never run extracted binaries here."""
import lzma
import io
import json
from pathlib import Path
import stat
import subprocess
import tarfile
import tomllib
import urllib.request
from prepare_guest import ROOT, newc, sha256, verify_metadata

RAM_MIB = 18
NET_RAM_MIB = 24
SOURCE = ROOT / 'guest/analysis'
CACHE = ROOT / '.cache/guest-downloads'
EVIDENCE = ROOT / 'docs/evidence'
MEMBERS = {'base-files': ['usr/lib/os-release'], 'dash': ['usr/bin/dash'],
           'libc6': ['usr/lib/x86_64-linux-gnu/libc.so.6',
                     'usr/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2']}


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args):
        raise RuntimeError('unexpected Ubuntu archive redirect')


def packages():
    config = tomllib.loads((ROOT / 'config/guest-sources.toml').read_text())
    archive = 'https://archive.ubuntu.com/ubuntu/'
    if config['archive'] != archive:
        raise RuntimeError('unexpected archive')
    CACHE.mkdir(parents=True, exist_ok=True)
    proof, files = [], {}
    for pkg in json.loads((ROOT / 'config/analysis-ubuntu.json').read_text()):
        check = verify_metadata(pkg, config['archive_key_fingerprint'])
        url = archive + pkg['filename']
        dest = CACHE / Path(url).name
        if dest.exists():
            data = dest.read_bytes()
        else:
            with urllib.request.build_opener(NoRedirect()).open(url, timeout=30) as response:
                data = response.read(pkg['size'] + 1)
        if len(data) != pkg['size'] or sha256(data) != pkg['sha256']:
            raise RuntimeError('Ubuntu archive length or hash mismatch')
        if not dest.exists():
            dest.write_bytes(data)
        contents = subprocess.run(['dpkg-deb', '--fsys-tarfile', str(dest)],
                                  capture_output=True, check=True, timeout=30).stdout
        members = {}
        with tarfile.open(fileobj=io.BytesIO(contents)) as tar:
            for path in MEMBERS[pkg['name']]:
                item = tar.getmember('./' + path)
                if not item.isfile() or item.size > 4 * 1024 * 1024:
                    raise RuntimeError('unexpected package member')
                files[path] = tar.extractfile(item).read()
                members[path] = sha256(files[path])
        proof.append({**pkg, **check, 'url': url, 'members': members})
        print(pkg['name'], 'verified', flush=True)
    (EVIDENCE / 'stage4-ubuntu.json').write_text(json.dumps(proof, indent=2) + '\n')
    return files


def build():
    files = packages()
    init = ROOT / '.cache/analysis-init'
    flags = ['-std=c23', '-Os', '-s', '-fstack-protector-strong', '-D_FORTIFY_SOURCE=3',
             '-Wall', '-Wextra', '-Werror', '-Wconversion', '-Wshadow', '-Wformat=2', '-Wl,-z,relro,-z,now,--build-id=none']
    subprocess.run(['/usr/bin/gcc', *flags, str(SOURCE / 'init.c'), '-o', str(init)], check=True)
    files['init'] = init.read_bytes()
    commands = ROOT / '.cache/analysis-files'
    subprocess.run(['/usr/bin/gcc', *flags, str(SOURCE / 'files.c'), '-o', str(commands)], check=True)
    files['usr/bin/files'] = commands.read_bytes()
    files['probe.sh'] = (SOURCE / 'probe.sh').read_bytes()
    files['etc/session'] = b'pristine'
    files['decoy'] = b'SYNTHETIC\n'
    entries = [(name, stat.S_IFDIR | (0o1777 if name == 'tmp' else 0o755), b'', 0, 0)
               for name in ('dev', 'proc', 'tmp', 'usr', 'usr/bin', 'usr/lib',
                            'usr/lib/x86_64-linux-gnu', 'lib64', 'etc', 'lower', 'state', 'merged', 'home', 'var')]
    entries += [('dev/console', stat.S_IFCHR | 0o600, b'', 5, 1),
                ('bin', stat.S_IFLNK | 0o777, b'usr/bin', 0, 0),
                ('usr/bin/sh', stat.S_IFLNK | 0o777, b'dash', 0, 0),
                ('lib', stat.S_IFLNK | 0o777, b'usr/lib', 0, 0),
                ('lib64/ld-linux-x86-64.so.2', stat.S_IFLNK | 0o777,
                 b'/usr/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2', 0, 0),
                ('etc/os-release', stat.S_IFLNK | 0o777, b'/usr/lib/os-release', 0, 0)]
    entries += [('usr/bin/'+name, stat.S_IFLNK | 0o777, b'files', 0, 0)
                for name in ('cat','ls','cp','mv','rm','mkdir','rmdir','touch')]
    entries += [(path, stat.S_IFREG | (0o444 if path in ('probe.sh', 'decoy', 'usr/lib/os-release')
                                       else 0o555), data, 0, 0) for path, data in files.items()]
    payload = lzma.compress(newc(entries), check=lzma.CHECK_CRC32, filters=[
        {'id': lzma.FILTER_X86}, {'id': lzma.FILTER_LZMA2, 'dict_size': 128*1024,
                                 'preset': 9 | lzma.PRESET_EXTREME}])
    dest = ROOT / 'guest/minimal-linux/artifacts'
    build = json.loads((EVIDENCE/'disk-kernel-build.json').read_text())
    kernel = Path(build['kernel_path']).read_bytes()
    if sha256(kernel) != build['kernel_sha256']:
        raise RuntimeError('minimal kernel required')
    if 2*1024**2 + int.from_bytes(kernel[0x260:0x264], 'little') + len(payload) + 4096 >= RAM_MIB*1024**2:
        raise RuntimeError('analysis RAM layout exceeded')
    net_build = json.loads((EVIDENCE/'net-kernel-build.json').read_text())
    net_kernel = Path(net_build['kernel_path']).read_bytes()
    if sha256(net_kernel) != net_build['kernel_sha256']:
        raise RuntimeError('mock-net kernel required')
    if 2*1024**2 + int.from_bytes(net_kernel[0x260:0x264], 'little') + len(payload) + 4096 >= NET_RAM_MIB*1024**2:
        raise RuntimeError('mock-net RAM layout exceeded')
    manifest = dict(kernel_sha256=sha256(kernel), net_kernel_sha256=sha256(net_kernel),
                    initrd_sha256=sha256(payload), initrd_bytes=len(payload),
                    kernel_bytes=len(kernel), net_kernel_bytes=len(net_kernel),
                    guest_mib=RAM_MIB, net_guest_mib=NET_RAM_MIB,
                    probe_bytes=len(files['probe.sh']), probe_sha256=sha256(files['probe.sh']),
                    init_sha256=sha256(files['init']), flags=flags)
    (dest/'vmlinuz-disk').write_bytes(kernel)
    (dest/'vmlinuz-net').write_bytes(net_kernel)
    (dest/'analysis.cpio.xz').write_bytes(payload)
    (ROOT/'crates/backend-kvm/src/analysis_hash.rs').write_text(
        f'pub const ANALYSIS_RAM_MIB: u32 = {RAM_MIB};\n'
        f'pub const NET_RAM_MIB: u32 = {NET_RAM_MIB};\n'
        f'pub const DISK_KERNEL_SHA256: &str = "{sha256(kernel)}";\n'
        f'pub const NET_KERNEL_SHA256: &str = "{sha256(net_kernel)}";\n'
        f'pub const ANALYSIS_SHA256: &str = "{sha256(payload)}";\n'
        f'pub const PROBE_SHA256: &str = "{manifest["probe_sha256"]}";\n')
    (SOURCE/'manifest.json').write_text(json.dumps(manifest, indent=2) + '\n')
    print(json.dumps(manifest))


if __name__ == '__main__':
    build()
