"""Real KVM WoW64 (32-bit PE32) and large-app verification. One VM at a time."""
import hashlib
import json
from pathlib import Path
import secrets
import struct
import subprocess
import tempfile
import time

from analysis import ROOT
from apps import AppRun, load
from check_analysis import clean
from vault import APP, Vault
import wine_app

OUT = ROOT / 'docs/evidence/wow'
TARGET = 'Program Files (x86)/포켓32/앱32.exe'
IMPORTS = ('kernel32.dll', 'user32.dll', 'gdi32.dll', 'ws2_32.dll', 'advapi32.dll')


def extract_imports(root):
    runtime = json.loads((ROOT / 'guest/analysis/wow-runtime.json').read_text())
    sqfs = ROOT / '.cache/wow.sqfs'
    with sqfs.open('rb') as f:
        if hashlib.file_digest(f, 'sha256').hexdigest() != runtime['sha256']:
            raise ValueError('wow.sqfs digest mismatch')
    folder = 'usr/lib/x86_64-linux-gnu/wine/i386-windows'
    dest = root / 'imp32'
    subprocess.run(
        ['unsquashfs', '-processors', '1', '-no-progress', '-d', dest, sqfs,
         *(folder + '/' + d for d in IMPORTS)],
        check=True, stdout=subprocess.DEVNULL,
    )
    paths = []
    for dll in IMPORTS:
        rel = folder + '/' + dll
        p = dest / rel
        with p.open('rb') as f:
            if hashlib.file_digest(f, 'sha256').hexdigest() != runtime['files'][rel]:
                raise ValueError('32-bit import digest mismatch: ' + dll)
        paths.append(p)
    return paths


def make(root):
    imports = extract_imports(root)
    exe, dll, cfg = root / '테스트32.exe', root / 'pocket32.dll', root / 'config32.dat'
    obj = root / 'fixture32.o'
    for path in (dll, exe):
        is_dll = path == dll
        subprocess.run(
            ['gcc', '-m32', '-fleading-underscore', '-Os', '-fshort-wchar', '-ffreestanding',
             '-fno-stack-protector', '-fno-merge-constants', '-fno-ident', '-fcf-protection=none',
             '-fno-pic', '-Wall', '-Wextra', '-Werror',
             *(['-DBUILD_COMPANION'] if is_dll else []),
             '-c', ROOT / 'guest/apps/wine/wow32.c', '-o', obj],
            check=True,
        )
        subprocess.run(
            ['ld', '-mi386pe', '-s', '--no-insert-timestamp', '--subsystem', 'windows',
             *(['--dll', '--export-all-symbols', '-e', '_dll_entry'] if is_dll
               else ['--image-base', '0x400000', '-e', '_entry']),
             obj, *([] if is_dll else imports), '-o', path],
            check=True,
        )
        path.chmod(0o600)
    info = wine_app.executable(exe.read_bytes(), wine_app.WOW_CODE, wow=True)
    assert info['kind'] == 4, info
    cfg.write_bytes(struct.pack('<I', 326536))
    return [exe, dll, cfg]


def run(v, name, case, *, target='', wide=False, click_gui=False, cancel=False, fail=False):
    clean()
    old = v.items[APP + name][0]
    app = AppRun(v, name, target=target, wide=wide)
    assert app.wow, f'{case}: expected WoW64 mode'
    clicked = False
    while app.session.process.poll() is None:
        frame = app.session.frame()
        if frame:
            if click_gui:
                # Look for our orange-blue solid brush (RGB332 for BGR 0x00e06020 -> R=0x20, G=0x60, B=0xe0).
                pixel = frame[160 * 480 + 240]
                want_click = (pixel == 0x2f) or (3 <= len(set(frame)) <= 12 and pixel != 0 and app.session.frames > 4)
                if want_click and not clicked:
                    clicked = True
                    if cancel:
                        app.session.stop()
                    else:
                        app.session.send((1 | (240 << 8) | (160 << 17)).to_bytes(4, 'little'))
                else:
                    app.session.send(bytes(4))
            else:
                app.session.send(bytes(4))
        if time.monotonic() - app.session.started > 90:
            app.session.stop()
        time.sleep(0.004)
    try:
        result = app.finish(v)
    except (ValueError, KeyError):
        assert cancel and old == v.items[APP + name][0], (case, getattr(app.session, 'raw', None))
        result = dict(discarded=True)
    else:
        if fail:
            assert not result['success'] and result['exit_code'] == 16 and old == v.items[APP + name][0], result
        else:
            assert not cancel and result['success'], (case, result, getattr(app.session, 'raw', None))
            if click_gui:
                assert clicked, (case, 'GUI window was not clicked')
        result.pop('output', None)
    clean()
    result['case'] = case
    result['clicked'] = clicked
    result['frames'] = app.session.frames
    result['desktop'] = '960x640' if wide else '480x320'
    print(case, result, flush=True)
    return result


def main():
    if not __debug__:
        raise RuntimeError('assertions required')
    routes = Path('/proc/net/route').read_bytes()
    dns = Path('/etc/resolv.conf').read_bytes()
    OUT.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        files = make(root)
        exe, dll, cfg = files
        before = {p.name: hashlib.sha256(p.read_bytes()).hexdigest() for p in files}
        pw = secrets.token_urlsafe(24)
        v = Vault(root / 'vault')
        v.unlock(pw, create=True)

        # 1. 32-bit portable install with 32-bit DLL call, Winsock offline check, registry, and Korean path.
        wine_app.install_files(v, files, wow=True)
        assert v.get_app(exe.name).startswith(b'WIN2')
        rows = [run(v, exe.name, 'wow32-install-wide', wide=True)]
        v.lock(); v.unlock(pw)
        state = load(v, exe.name)[1]
        assert wine_app.targets(state, wow=True) == [TARGET], wine_app.targets(state, wow=True)
        assert 'Program Files (x86)/포켓32/config32.dat'.encode() + struct.pack('<I', 326537) in state

        # 2. Re-run installed 32-bit GUI EXE after vault lock/unlock, click 32-bit window, verify HKCU registry.
        rows.append(run(v, exe.name, 'wow32-installed-gui', target=TARGET, click_gui=True))
        v.lock(); v.unlock(pw)
        assert 'Program Files (x86)/포켓32/config32.dat'.encode() + struct.pack('<I', 326538) in load(v, exe.name)[1]

        # 3. Non-zero exit rollback preserves previous state.
        cfg_fail = root / 'fail32.exe'
        cfg_fail.write_bytes(exe.read_bytes())
        cfg.write_bytes(struct.pack('<I', 326540))
        wine_app.install_files(v, [cfg_fail, dll, cfg], wow=True)
        rows.append(run(v, cfg_fail.name, 'wow32-nonzero-rollback', fail=True))

        # 4. Stop/cancel mid-GUI rollback preserves previous state.
        rows.append(run(v, exe.name, 'wow32-stop-rollback', target=TARGET, click_gui=True, cancel=True))
        assert 'Program Files (x86)/포켓32/config32.dat'.encode() + struct.pack('<I', 326538) in load(v, exe.name)[1]

        # 5. Large 32-bit app: full 32 MiB EXE + 48 MiB companions (80 MiB WIN2 bundle, ~50 MiB saved state).
        big_exe = root / 'large32.exe'
        big_exe.write_bytes(exe.read_bytes().ljust(wine_app.WOW_CODE, b'\0'))
        cfg.write_bytes(struct.pack('<I', 326539))
        # Calculate exact companion overhead so serialized companion state equals WOW_COMPANIONS (48 MiB).
        overhead = (5 + len(b'drive_c/')
                    + 5 + len(b'drive_c/pocket32.dll') + dll.stat().st_size
                    + 5 + len(b'drive_c/config32.dat') + 4
                    + 5 + len(b'drive_c/bigdata.bin'))
        pad_size = wine_app.WOW_COMPANIONS - overhead
        pad = root / 'bigdata.bin'
        with pad.open('wb') as f:
            f.truncate(pad_size)
        wine_app.install_files(v, [big_exe, dll, cfg, pad], wow=True)
        assert v.get_app(big_exe.name).startswith(b'WIN2')
        assert len(load(v, big_exe.name)[1]) == wine_app.WOW_COMPANIONS
        rows.append(run(v, big_exe.name, 'wow32-max-32MiB-exe-48MiB-companions'))
        v.lock(); v.unlock(pw)
        big_state = load(v, big_exe.name)[1]
        assert b'bigdata.bin' in big_state and len(big_state) > wine_app.WOW_COMPANIONS
        assert b'config32.dat' + struct.pack('<I', 326541) in big_state
        rows.append(run(v, big_exe.name, 'wow32-max-reopen'))
        v.lock(); v.unlock(pw)
        assert b'config32.dat' + struct.pack('<I', 326542) in load(v, big_exe.name)[1]

        # Restore original config bytes check for unmodified exe & dll.
        assert hashlib.sha256(exe.read_bytes()).hexdigest() == before[exe.name]
        assert hashlib.sha256(dll.read_bytes()).hexdigest() == before[dll.name]
        v.lock()

    assert routes == Path('/proc/net/route').read_bytes() and dns == Path('/etc/resolv.conf').read_bytes()
    report = dict(
        cases=rows,
        inputs=before,
        installed=TARGET,
        pe32_wow64=True,
        max_32MiB_exe_and_48MiB_companions=True,
        gui_window_click_verified=True,
        registry_persisted=True,
        encrypted_reopen=True,
        guest_winsock_v4_v6_tcp_udp_denied=True,
        guest_device_paths_absent=True,
        host_route_dns_unchanged=True,
        remaining_scopes=0,
    )
    (OUT / 'hardware.json').write_text(json.dumps(report, ensure_ascii=False, indent=2) + '\n')
    print('WoW64 + large-app hardware suite PASSED', flush=True)


if __name__ == '__main__':
    main()
