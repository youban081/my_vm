"""Extract only wg after checking signed Ubuntu metadata. No system install."""
import hashlib
import json
import subprocess
import tempfile
import urllib.request
from prepare_guest import ROOT, verify_metadata

PACKAGE = dict(name='wireguard-tools', suite='resolute', version='1.0.20250521-1ubuntu1',
               filename='pool/main/w/wireguard/wireguard-tools_1.0.20250521-1ubuntu1_amd64.deb',
               sha256='e948f176ea0324252b7f07327becd1d5df14290ef4fafa392a9d41e96b0459c8')
SIGNER = 'F6ECB3762474EDA9D21B7022871920D1991BC93C'
URL = 'https://archive.ubuntu.com/ubuntu/' + PACKAGE['filename']
RELEASE = '25afcf75dd3624ff4a516d955c54a01ba9f1a384868c9877cd74dc0eda55bcae'


def main():
    proof = verify_metadata(PACKAGE, SIGNER)
    from prepare_guest import APT_LISTS
    index = APT_LISTS / 'kr.archive.ubuntu.com_ubuntu_dists_resolute_InRelease'
    raw = index.read_bytes()
    if hashlib.sha256(raw).hexdigest() != proof['inrelease_sha256'] or not any(
        line.split() == [RELEASE, '98', 'main/binary-amd64/Release'] for line in raw.decode().splitlines()
    ):
        raise ValueError('release pin mismatch')
    folder = ROOT / '.tools/bin'
    folder.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=folder) as tmp:
        from pathlib import Path
        pkg = Path(tmp) / 'wg.deb'
        with urllib.request.urlopen(URL, timeout=20) as response:
            data = response.read(1024 * 1024)
            if response.url != URL or hashlib.sha256(data).hexdigest() != PACKAGE['sha256']:
                raise ValueError('package mismatch')
        pkg.write_bytes(data)
        subprocess.run(['/usr/bin/dpkg-deb','-x',pkg,tmp], check=True)
        wg = Path(tmp) / 'usr/bin/wg'
        proof.update(package=PACKAGE, url=URL, test_asset_sha256=RELEASE,
                     binary_sha256=hashlib.sha256(wg.read_bytes()).hexdigest())
        wg.replace(folder / 'wg')
    for k in ['signature_status','signature_log']:
        del proof[k]
    (ROOT/'docs/evidence/download-wg.json').write_text(json.dumps(proof, indent=2)+'\n')
    print(proof['binary_sha256'])


if __name__ == '__main__':
    main()
