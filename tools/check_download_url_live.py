"""Opt-in live check of the GUI download path (`download_gateway.py --fetch-url`).

Fetches two pinned public files on either side of 64 KiB through the WireGuard namespace. TLS ends in
the download VM's guest client; the host relays ciphertext and receives a DLF1 envelope only
after VM disposal and tunnel removal. Expected size and SHA-256 come from the signed Ubuntu
resolute InRelease (release pocket, frozen). The downloaded bytes are never executed or saved.
Run through `MY_VM_LIVE_VPN=1 make test-download-vpn`.
"""
import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tools'))
from download_gateway import decode_dlf1  # noqa: E402

BASE = 'https://archive.ubuntu.com/ubuntu/dists/resolute/main/dep11/'
FIXTURES = (
    ('icons-64x64@2.tar.gz', 33457, '68815671196f60987e4f46a3d6d3d1ed0a50b071031b08d62163ab3a88198f34'),
    ('Components-amd64.yml.xz', 394916, '00b2385e6f8653d84938cf3fe0f4ff6e2c49b6791fafcc4edc52a4f3354d4bc7'),
)


def main():
    if os.environ.get('MY_VM_LIVE_VPN') != '1':
        sys.exit('Refusing: live VPN check needs MY_VM_LIVE_VPN=1')
    for name, size, expected in FIXTURES:
        check(BASE + name, size, expected)


def check(url, size, expected):
    result = subprocess.run(
        ['/usr/bin/python3', '-I', str(ROOT / 'tools/download_gateway.py'), '--fetch-url'],
        input=(url + '\n').encode('ascii'), capture_output=True, timeout=180,
        env={'PATH': '/usr/sbin:/usr/bin', 'HOME': str(Path.home())})
    if result.returncode:
        sys.exit('URL download refused')
    body, digest = decode_dlf1(result.stdout)
    if len(body) != size or digest != expected:
        sys.exit('URL download digest or size mismatch')
    print(f'URL download through the guest TLS client: {len(body)} bytes, SHA-256 matches the'
          ' signed Ubuntu index; envelope released after disposal and tunnel removal')


if __name__ == '__main__':
    main()
