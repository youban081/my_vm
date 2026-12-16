"""Run only a local, synthetic PE and its companion DLL, inside one protected VM at a time."""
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
from vault import Vault
import wine_app

OUT=ROOT/'docs/evidence/wine-compat'
TARGET='한글 앱/실행.exe'


def make(root):
    lib=ROOT/'.cache/wine-root/usr/lib/x86_64-linux-gnu/wine/x86_64-windows'
    pins=json.loads((ROOT/'docs/evidence/wine/cache.json').read_text())['retained_test_imports']
    imports=[lib/'kernel32.dll',lib/'ws2_32.dll',lib/'user32.dll']
    for p in imports:
        with p.open('rb') as f:
            if hashlib.file_digest(f,'sha256').hexdigest()!=pins[p.name]:raise ValueError('link input')
    exe,dll,settings=root/'테스트.exe',root/'pocket-math.dll',root/'settings.dat'
    obj=root/'fixture.o'
    for path in (dll,exe):
        build=path==dll
        subprocess.run(['gcc','-Os','-fshort-wchar','-ffreestanding','-mabi=ms','-fno-stack-protector',
                        '-fno-merge-constants','-fno-ident','-fcf-protection=none','-fpic','-Wall','-Wextra','-Werror',
                        *(['-DBUILD_COMPANION'] if build else []),'-c',ROOT/'guest/apps/wine/portable.c','-o',obj],check=True)
        subprocess.run(['ld','-mi386pep','-s','--no-insert-timestamp','--subsystem','windows',
                        *(['--dll','--export-all-symbols','-e','dll_entry'] if build else ['-e','entry']),obj,
                        *([] if build else imports),'-o',path],check=True)
        path.chmod(0o600)
    settings.write_bytes(struct.pack('<I',126536))
    return [exe,dll,settings]


def run(v,name,target='',wide=False):
    clean()
    app=AppRun(v,name,target=target,wide=wide)
    while app.session.process.poll() is None:
        if app.session.frame():app.session.send(bytes(4))
        if time.monotonic()-app.session.started>65:app.session.stop()
        time.sleep(.004)
    try:result=app.finish(v)
    except ValueError:
        print(getattr(app.session,'raw',None))
        raise
    clean()
    assert result['success'],result
    result.pop('output')
    result['desktop']='960x640' if wide else '480x320'
    print('restored' if target else 'portable',result,flush=True)
    return result


def main():
    if not __debug__:raise RuntimeError('assertions required')
    routes=Path('/proc/net/route').read_bytes()
    dns=Path('/etc/resolv.conf').read_bytes()
    with tempfile.TemporaryDirectory() as tmp:
        root=Path(tmp)
        files=make(root)
        exe,dll,settings=files
        before={p.name:hashlib.sha256(p.read_bytes()).hexdigest() for p in files}
        pw=secrets.token_urlsafe(24)
        v=Vault(root/'vault')
        v.unlock(pw,create=True)
        wine_app.install_files(v,files)
        assert not list((ROOT/'.state/stage3/sessions').iterdir())
        load_initial=load(v,exe.name)[1]
        rows=[run(v,exe.name,wide=True)]
        v.lock();v.unlock(pw)
        state=load(v,exe.name)[1]
        assert wine_app.targets(state)==[TARGET],wine_app.targets(state)
        assert '한글 앱/settings.dat'.encode()+struct.pack('<I',126537) in state
        rows.append(run(v,exe.name,TARGET))
        v.lock();v.unlock(pw)
        assert '한글 앱/settings.dat'.encode()+struct.pack('<I',126538) in load(v,exe.name)[1]
        assert all(hashlib.sha256(p.read_bytes()).hexdigest()==before[p.name] for p in files)
        # Full 2 MiB EXE plus exactly 3 MiB of serialized companion records.
        big=root/'large.exe'
        big.write_bytes(exe.read_bytes().ljust(wine_app.CODE,bytes(1)))
        padding=wine_app.COMPANIONS-len(load_initial)-len(b'drive_c/padding.bin')-5
        pad=root/'padding.bin'
        with pad.open('wb') as f:f.truncate(padding)
        settings.write_bytes(struct.pack('<I',126539))
        wine_app.install_files(v,[big,dll,settings,pad])
        assert len(load(v,big.name)[1])==wine_app.COMPANIONS
        rows.append(run(v,big.name))
        assert b'padding.bin' in load(v,big.name)[1]
        v.lock();v.unlock(pw)
        rows.append(run(v,big.name))
        v.lock()
    assert routes==Path('/proc/net/route').read_bytes() and dns==Path('/etc/resolv.conf').read_bytes()
    report=dict(cases=rows,inputs=before,installed=TARGET,max_input=True,relative_config=True,local_dll_call=True,
                encrypted_reopen=True,originals_unchanged=True,guest_winsock_v4_v6_tcp_udp_denied=True,
                guest_device_paths_absent=True,host_route_dns_unchanged=True,remaining_scopes=0)
    (OUT/'portable.json').write_text(json.dumps(report,ensure_ascii=False,indent=2)+'\n')


if __name__=='__main__':main()
