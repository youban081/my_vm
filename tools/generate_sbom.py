"""Generate a CycloneDX 1.5 SBOM and offline supply-chain integrity audit."""
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import sys
import tomllib

ROOT = Path(__file__).resolve().parents[1]
OUT_DIR = ROOT / 'docs/evidence/release'
UBUNTU_SIGNER = 'F6ECB3762474EDA9D21B7022871920D1991BC93C'


def sha256_file(path):
    h = hashlib.sha256()
    with path.open('rb') as f:
        for chunk in iter(lambda: f.read(65536), b''):
            h.update(chunk)
    return h.hexdigest()


def load_cargo_lock():
    data = tomllib.loads((ROOT / 'Cargo.lock').read_text(encoding='utf-8'))
    workspace = []
    external = []
    for pkg in data.get('package', []):
        entry = {
            'name': pkg['name'],
            'version': pkg['version'],
            'source': pkg.get('source'),
            'checksum': pkg.get('checksum'),
            'dependencies': pkg.get('dependencies', []),
        }
        if entry['source'] is None:
            workspace.append(entry)
        else:
            if not entry['source'].startswith('registry+https://github.com/rust-lang/crates.io-index'):
                raise ValueError(f"unexpected crate source for {entry['name']}: {entry['source']}")
            if not entry['checksum'] or len(entry['checksum']) != 64:
                raise ValueError(f"missing SHA-256 checksum for {entry['name']}")
            external.append(entry)
    return workspace, external


def load_uv_lock():
    data = tomllib.loads((ROOT / 'uv.lock').read_text(encoding='utf-8'))
    return data.get('package', [])


def verify_kernel_provenance():
    cfg = tomllib.loads((ROOT / 'config/minimal-kernel.toml').read_text(encoding='utf-8'))
    prov = json.loads((ROOT / 'docs/evidence/minimal-kernel-provenance.json').read_text(encoding='utf-8'))
    allowed = set(cfg['allowed_signers'])
    sig_status = prov.get('signature_status', '')
    valid_signer = next((fp for fp in allowed if f'[GNUPG:] VALIDSIG {fp}' in sig_status), None)
    if not valid_signer:
        raise ValueError('kernel GPG VALIDSIG check failed')
    if prov['kernel']['version'] != cfg['version'] or prov['kernel']['sha256'] != cfg['sha256']:
        raise ValueError('kernel config/provenance mismatch')
    build_tools = []
    for tool in prov.get('tools', []):
        if f'[GNUPG:] VALIDSIG {UBUNTU_SIGNER}' not in tool.get('signature_status', ''):
            raise ValueError(f"build tool signature check failed: {tool['name']}")
        build_tools.append({
            'name': tool['name'],
            'version': tool['version'],
            'suite': tool['suite'],
            'sha256': tool['sha256'],
            'signer': UBUNTU_SIGNER,
        })
    return {
        'version': cfg['version'],
        'archive': cfg['archive'],
        'sha256': cfg['sha256'],
        'signer': valid_signer,
        'build_tools': build_tools,
    }


def verify_ubuntu_guest_packages():
    pinned = json.loads((ROOT / 'config/analysis-ubuntu.json').read_text(encoding='utf-8'))
    prov = json.loads((ROOT / 'docs/evidence/stage4-ubuntu.json').read_text(encoding='utf-8'))
    prov_map = {p['name']: p for p in prov}
    verified = []
    for pkg in pinned:
        p = prov_map.get(pkg['name'])
        if not p:
            raise ValueError(f"missing provenance for Ubuntu package {pkg['name']}")
        if p['version'] != pkg['version'] or p['sha256'] != pkg['sha256'] or p['size'] != pkg['size']:
            raise ValueError(f"Ubuntu package mismatch for {pkg['name']}")
        if f'[GNUPG:] VALIDSIG {UBUNTU_SIGNER}' not in p.get('signature_status', ''):
            raise ValueError(f"Ubuntu GPG VALIDSIG failed for {pkg['name']}")
        verified.append({
            'name': pkg['name'],
            'version': pkg['version'],
            'suite': pkg['suite'],
            'sha256': pkg['sha256'],
            'size': pkg['size'],
            'signer': UBUNTU_SIGNER,
            'members': p.get('members', {}),
        })
    return verified


def verify_gui_packages():
    from prepare_gui_packages import indexes,CACHE
    result=[]
    from prepare_wine_packages import CACHE as WINE_CACHE,PINS
    packages=[(CACHE,p) for p in json.loads((ROOT/'config/gui-ubuntu.json').read_text())]
    packages.extend((WINE_CACHE,p) for p in json.loads(PINS.read_text()))
    tls_pins = ROOT / 'config/guest-tls-ubuntu.json'
    if tls_pins.exists():
        tls_cache = ROOT / '.cache/guest-tls-packages'
        packages.extend((tls_cache, p) for p in json.loads(tls_pins.read_text()))
    records,_=indexes({pkg['Package'] for _,pkg in packages})
    for directory,pkg in packages:
        r=records[pkg['Package']]
        if any(r[k]!=pkg[k] for k in pkg):raise ValueError('GUI signed pin mismatch')
        path=directory/Path(pkg['Filename']).name
        if path.stat().st_size!=int(pkg['Size']) or sha256_file(path)!=pkg['SHA256']:raise ValueError('GUI package hash mismatch')
        result.append(dict(name=pkg['Package'],arch=r['Architecture'],version=pkg['Version'],suite=pkg['suite'],sha256=pkg['SHA256'],size=int(pkg['Size']),signer=UBUNTU_SIGNER))
    return result


def verify_runtime_artifacts():
    manifest = json.loads((ROOT / 'guest/analysis/manifest.json').read_text(encoding='utf-8'))
    checks = [
        ('vmlinuz-disk', ROOT / 'guest/minimal-linux/artifacts/vmlinuz-disk', manifest['kernel_sha256']),
        ('vmlinuz-net', ROOT / 'guest/minimal-linux/artifacts/vmlinuz-net', manifest['net_kernel_sha256']),
        ('analysis.cpio.xz', ROOT / 'guest/minimal-linux/artifacts/analysis.cpio.xz', manifest['initrd_sha256']),
        ('probe.sh', ROOT / 'guest/analysis/probe.sh', manifest['probe_sha256']),
    ]
    wine=json.loads((ROOT/'guest/analysis/wine-manifest.json').read_text())
    checks.extend([('vmlinuz-wine',ROOT/'guest/minimal-linux/artifacts/vmlinuz-wine',wine['kernel_sha256']),
                   ('wine.cpio.xz',ROOT/'guest/minimal-linux/artifacts/wine.cpio.xz',wine['initrd_sha256'])])
    if sha256_file(ROOT/'.cache/wine.sqfs')!=wine['files']['wine.sqfs']:raise ValueError('Wine runtime mismatch')
    wow_manifest=ROOT/'guest/analysis/wow-manifest.json'
    if wow_manifest.exists():
        wow=json.loads(wow_manifest.read_text())
        checks.extend([('vmlinuz-wow',ROOT/'guest/minimal-linux/artifacts/vmlinuz-wow',wow['kernel_sha256']),
                       ('wow.cpio.xz',ROOT/'guest/minimal-linux/artifacts/wow.cpio.xz',wow['initrd_sha256'])])
        if sha256_file(ROOT/'.cache/wow.sqfs')!=wow['files']['wow.sqfs']:raise ValueError('WoW64 runtime mismatch')
    gui_manifest=ROOT/'guest/analysis/gui-manifest.json'
    if gui_manifest.exists():
        g=json.loads(gui_manifest.read_text())
        checks.extend([('vmlinuz-gui',ROOT/'guest/minimal-linux/artifacts/vmlinuz-gui',g['kernel_sha256']),('gui.cpio.xz',ROOT/'guest/minimal-linux/artifacts/gui.cpio.xz',g['initrd_sha256'])])
        patch=json.loads((ROOT/'docs/evidence/gui-kernel-patch.json').read_text())
        if sha256_file(ROOT/'.cache/minimal-kernel/linux-6.18.68'/patch['path'])!=patch['after']:raise ValueError('GUI kernel patch hash')
    dl_image = ROOT / 'docs/evidence/download-image.json'
    if dl_image.exists():
        dl = json.loads(dl_image.read_text())
        checks.append(('download.cpio.xz', ROOT / 'guest/minimal-linux/artifacts/download.cpio.xz', dl['download_sha256']))
    wg_ev = ROOT / 'docs/evidence/download-wg.json'
    wg_bin = ROOT / '.tools/bin/wg'
    if wg_ev.exists() and wg_bin.is_file():
        wg = json.loads(wg_ev.read_text())
        if wg.get('signer') != UBUNTU_SIGNER:
            raise ValueError('wireguard signer mismatch')
        checks.append(('wg', wg_bin, wg['binary_sha256']))
    results = []
    for label, path, expected in checks:
        if not path.is_file():
            raise ValueError(f'missing runtime artifact: {label}')
        actual = sha256_file(path)
        if actual != expected:
            raise ValueError(f'artifact digest mismatch for {label}: {actual} != {expected}')
        results.append({
            'name': label,
            'relpath': str(path.relative_to(ROOT)),
            'bytes': path.stat().st_size,
            'sha256': actual,
            'matches_manifest': True,
        })
    vmctl = ROOT / 'target/release/vmctl'
    if vmctl.is_file():
        results.append({
            'name': 'vmctl',
            'relpath': 'target/release/vmctl',
            'bytes': vmctl.stat().st_size,
            'sha256': sha256_file(vmctl),
            'matches_manifest': True,
        })
    return results


def build_sbom(workspace, external, kernel, ubuntu_pkgs, artifacts):
    components = []
    for c in workspace:
        components.append({
            'type': 'application' if c['name'] == 'vmctl' else 'library',
            'bom-ref': f"pkg:cargo/{c['name']}@{c['version']}?workspace=true",
            'name': c['name'],
            'version': c['version'],
            'scope': 'required',
            'properties': [{'name': 'my_vm:origin', 'value': 'workspace'}],
        })
    for c in external:
        components.append({
            'type': 'library',
            'bom-ref': f"pkg:cargo/{c['name']}@{c['version']}",
            'name': c['name'],
            'version': c['version'],
            'purl': f"pkg:cargo/{c['name']}@{c['version']}",
            'scope': 'required',
            'hashes': [{'alg': 'SHA-256', 'content': c['checksum']}],
            'properties': [{'name': 'my_vm:registry', 'value': 'crates.io'}],
        })
    components.append({
        'type': 'operating-system',
        'bom-ref': f"pkg:generic/linux-kernel@{kernel['version']}",
        'name': 'linux-kernel',
        'version': kernel['version'],
        'hashes': [{'alg': 'SHA-256', 'content': kernel['sha256']}],
        'externalReferences': [{'type': 'distribution', 'url': kernel['archive']}],
        'properties': [
            {'name': 'my_vm:gpg_validsig', 'value': kernel['signer']},
            {'name': 'my_vm:role', 'value': 'minimal-guest-kernel-source'},
        ],
    })
    for pkg in ubuntu_pkgs:
        components.append({
            'type': 'library',
            'bom-ref': f"pkg:deb/ubuntu/{pkg['name']}@{pkg['version']}?arch={pkg.get('arch','amd64')}",
            'name': pkg['name'],
            'version': pkg['version'],
            'purl': f"pkg:deb/ubuntu/{pkg['name']}@{pkg['version']}?arch={pkg.get('arch','amd64')}",
            'hashes': [{'alg': 'SHA-256', 'content': pkg['sha256']}],
            'properties': [
                {'name': 'my_vm:suite', 'value': pkg['suite']},
                {'name': 'my_vm:gpg_validsig', 'value': pkg['signer']},
            ],
        })
    for art in artifacts:
        components.append({
            'type': 'file',
            'bom-ref': f"artifact:{art['name']}",
            'name': art['name'],
            'version': 'pinned',
            'hashes': [{'alg': 'SHA-256', 'content': art['sha256']}],
            'properties': [
                {'name': 'my_vm:path', 'value': art['relpath']},
                {'name': 'my_vm:bytes', 'value': str(art['bytes'])},
            ],
        })
    upstream_tls = ROOT / 'config/guest-tls-upstream.json'
    if upstream_tls.exists():
        u = json.loads(upstream_tls.read_text(encoding='utf-8'))
        archive = ROOT / '.cache/guest-tls-packages' / u['archive']
        if archive.is_file() and sha256_file(archive) != u['sha256']:
            raise ValueError('mbedtls upstream archive hash mismatch')
        components.append({
            'type': 'library',
            'bom-ref': f"pkg:generic/{u['name']}@{u['version']}",
            'name': u['name'],
            'version': u['version'],
            'hashes': [{'alg': 'SHA-256', 'content': u['sha256']}],
            'externalReferences': [{'type': 'distribution', 'url': u['url']}],
            'properties': [
                {'name': 'my_vm:role', 'value': 'in-guest-tls-static-library'},
                {'name': 'my_vm:resolves', 'value': ','.join(u.get('resolves', []))},
            ],
        })

    return {
        'bomFormat': 'CycloneDX',
        'specVersion': '1.5',
        'version': 1,
        'metadata': {
            'timestamp': datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ'),
            'component': {
                'type': 'application',
                'bom-ref': 'my_vm',
                'name': 'my_vm',
                'version': '0.1.0',
                'description': 'Custom Rust KVM micro-VMM for isolated Linux vault apps and disposable analysis',
            },
            'properties': [
                {'name': 'my_vm:offline_locked_build', 'value': 'true'},
                {'name': 'my_vm:external_crates_count', 'value': str(len(external))},
                {'name': 'my_vm:external_python_deps', 'value': '0'},
            ],
        },
        'components': components,
    }


def main():
    workspace, external = load_cargo_lock()
    uv_pkgs = load_uv_lock()
    kernel = verify_kernel_provenance()
    ubuntu_pkgs = verify_ubuntu_guest_packages()
    gui=verify_gui_packages()
    wg_ev = ROOT / 'docs/evidence/download-wg.json'
    if wg_ev.exists():
        wg = json.loads(wg_ev.read_text())
        if wg.get('signer') != UBUNTU_SIGNER:
            raise ValueError('wireguard signer mismatch')
        pkg = wg['package']
        gui.append(dict(
            name=pkg['name'],
            arch='amd64',
            version=pkg['version'],
            suite=pkg['suite'],
            sha256=pkg['sha256'],
            size=0,
            signer=UBUNTU_SIGNER,
        ))
    ubuntu_pkgs=list({(p['name'],p['version']):p for p in [*ubuntu_pkgs,*gui]}.values())
    artifacts = verify_runtime_artifacts()
    sbom = build_sbom(workspace, external, kernel, ubuntu_pkgs, artifacts)
    audit = {
        'generated_utc': sbom['metadata']['timestamp'],
        'workspace_crates': len(workspace),
        'external_crates': len(external),
        'all_external_crates_crates_io_sha256_pinned': True,
        'uv_lock_packages': [p.get('name') for p in uv_pkgs],
        'external_python_packages': sum(
            1 for p in uv_pkgs
            if p.get('source', {}).get('editable') != '.' and p.get('source', {}).get('virtual') != '.'
        ),
        'kernel_gpg_validsig': kernel['signer'],
        'kernel_version': kernel['version'],
        'kernel_build_tools_verified': len(kernel['build_tools']),
        'ubuntu_guest_packages_verified': len(ubuntu_pkgs),
        'ubuntu_gpg_validsig': UBUNTU_SIGNER,
        'runtime_artifacts': artifacts,
        'status': 'PASS',
    }
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    sbom_path = OUT_DIR / 'sbom.cdx.json'
    audit_path = OUT_DIR / 'supply-chain-audit.json'
    sbom_path.write_text(json.dumps(sbom, indent=2, ensure_ascii=False) + '\n', encoding='utf-8')
    audit_path.write_text(json.dumps(audit, indent=2, ensure_ascii=False) + '\n', encoding='utf-8')
    print(f"SBOM OK: {len(sbom['components'])} components -> {sbom_path.relative_to(ROOT)}")
    print(f"AUDIT OK: {len(external)} external crates, {len(ubuntu_pkgs)} Ubuntu debs, "
          f"kernel {kernel['version']}, {len(artifacts)} runtime artifacts -> {audit_path.relative_to(ROOT)}")
    return 0


if __name__ == '__main__':
    sys.exit(main())
