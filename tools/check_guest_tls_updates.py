"""Flag when Ubuntu publishes a newer pinned guest TLS package (no download, no install).

Reads the apt index files this machine already has for resolute, resolute-updates and
resolute-security and compares each pinned package in config/guest-tls-ubuntu.json with the
newest version listed there (`dpkg --compare-versions`). It only reports; moving the pin is a
reviewed change through tools/prepare_guest_tls.py, which verifies the signed index chain.
Open item: libmbedtls-dev 3.6.5-0.1ubuntu2 predates the CVE-2026-25835 fix (upstream 3.6.6).
Exit status: 0 = pins current, 3 = newer version listed, 2 = index files missing.
"""
import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
LISTS = Path('/var/lib/apt/lists')
SUITES = ('resolute', 'resolute-updates', 'resolute-security')


def listed_versions(package, component):
    versions = []
    for suite in SUITES:
        for index in LISTS.glob(f'*_ubuntu_dists_{suite}_{component}_binary-amd64_Packages'):
            current = None
            with index.open('rb') as f:
                for line in f:
                    if line.startswith(b'Package: '):
                        current = line[9:].strip().decode('ascii', 'replace')
                    elif current == package and line.startswith(b'Version: '):
                        versions.append((line[9:].strip().decode('ascii', 'replace'), suite))
    return versions


def newer(a, b):
    return subprocess.run(['dpkg', '--compare-versions', a, 'gt', b]).returncode == 0


def main():
    pins = json.loads((ROOT / 'config/guest-tls-ubuntu.json').read_text())
    status = 0
    for pin in pins:
        component = pin['Filename'].split('/')[1]
        seen = listed_versions(pin['Package'], component)
        if not seen:
            print(f"{pin['Package']}: no local index lists it (run apt update?)")
            status = max(status, 2)
            continue
        best = seen[0]
        for v in seen[1:]:
            if newer(v[0], best[0]):
                best = v
        if newer(best[0], pin['Version']):
            print(f"{pin['Package']}: UPDATE AVAILABLE {best[0]} in {best[1]} "
                  f"(pinned {pin['Version']}); re-pin with tools/prepare_guest_tls.py")
            status = 3
        else:
            print(f"{pin['Package']}: pinned {pin['Version']} is the newest listed")
    return status


if __name__ == '__main__':
    sys.exit(main())
