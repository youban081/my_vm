"""Offline Wine KVM integration. Only self-built harmless input, temporary vault."""
from pathlib import Path
import json
import hashlib
import secrets
import subprocess
import tempfile
import time
from analysis import ROOT
from apps import AppRun,install_path,load
from vault import Vault, APP
from check_analysis import clean
import wine_app

OUT=ROOT/'docs/evidence/wine-compat'
TARGET='Program Files/Pocket/Proof.exe'

def make(directory):
    lib=ROOT/'.cache/wine-root/usr/lib/x86_64-linux-gnu/wine/x86_64-windows'
    expected=json.loads((ROOT/'docs/evidence/wine/cache.json').read_text())['retained_test_imports']
    for dll in ('kernel32.dll','user32.dll','ws2_32.dll','advapi32.dll'):
        with (lib/dll).open('rb') as f:
            if hashlib.file_digest(f,'sha256').hexdigest()!=expected[dll]:
                raise ValueError('Wine fixture import mismatch')
    obj=directory/'fixture.o'
    exe=directory/'setup.exe'
    subprocess.run(['gcc','-fno-merge-constants','-fno-ident','-fcf-protection=none','-c','-Os',
        '-fno-stack-protector','-fno-asynchronous-unwind-tables','-fpic','-mabi=ms','-ffreestanding',
        ROOT/'guest/apps/wine/offline-test.c','-o',obj],check=True)
    subprocess.run(['ld','-mi386pep','--image-base','0x400000','-s','--no-insert-timestamp',
        '--subsystem','windows','-e','entry',obj,*(lib/(dll+'.dll') for dll in ('kernel32','user32','ws2_32','advapi32')),
        '-o',exe],check=True)
    exe.chmod(0o600)
    return exe

def run(v,name,case,target='',cancel=False,fail=False):
    clean()
    old=v.items[APP+name][0]
    r=AppRun(v,name,target=target)
    start=time.monotonic()
    clicked=False
    while r.session.process.poll() is None:
        frame=r.session.frame()
        if frame:
            click=3<=len(set(frame))<=15 and frame[180*480+223]!=0
            if click:clicked=True
            if cancel and clicked or time.monotonic()-start>55:r.session.stop()
            else:r.session.send((1|(238<<8)|(180<<17)).to_bytes(4,'little') if click else bytes(4))
        elif time.monotonic()-start>55:r.session.stop()
        time.sleep(.005)
    try:
        result=r.finish(v)
    except (ValueError,KeyError):
        assert cancel and clicked and old==v.items[APP+name][0],(case,getattr(r.session,'raw',None))
        result=dict(discarded=True)
    else:
        if fail:
            assert not result['success'] and result['exit_code']==16 and old==v.items[APP+name][0],result
        else:
            assert not cancel and result['success'] and clicked,(case,result,getattr(r.session,'raw',None))
            code,state=load(v,name)
            assert wine_app.targets(state)==[TARGET],wine_app.targets(state)
            assert (b'Pocket.datSAVED' if target else b'Pocket.datSETUP') in state
            assert code[:2]==b'MZ'
        result.pop('output')
    clean()
    print(case,result,flush=True)
    return dict(case=case,clicked=clicked,frames=r.session.frames,**result)

def main():
    if not __debug__:raise RuntimeError('assertions required')
    routes=Path('/proc/net/route').read_bytes()
    dns=Path('/etc/resolv.conf').read_bytes()
    with tempfile.TemporaryDirectory() as tmp:
        d=Path(tmp);v=Vault(d/'vault');pw=secrets.token_urlsafe(20)
        v.unlock(pw,create=True)
        exe=make(d)
        raw=exe.read_bytes()
        install_path(v,exe)
        rows=[run(v,exe.name,'setup')]
        assert not any(b'Pocket.datSETUP' in p.read_bytes() for p in v.path.iterdir() if p.is_file())
        v.lock();v.unlock(pw)
        rows.append(run(v,exe.name,'installed-exe',TARGET))
        v.lock();v.unlock(pw)
        assert b'Pocket.datSAVED' in load(v,exe.name)[1]
        rows.append(run(v,exe.name,'nonzero-rollback',fail=True))
        exe2=d/'second.exe';exe2.write_bytes(raw.ljust(wine_app.CODE,b'\0'))
        install_path(v,exe2)
        rows.append(run(v,exe2.name,'independent-2MiB'))
        rows.append(run(v,exe2.name,'stop-rollback',TARGET,cancel=True))
        assert b'Pocket.datSETUP' in load(v,exe2.name)[1]
        assert exe.read_bytes()==raw
        v.lock()
    assert routes==Path('/proc/net/route').read_bytes() and dns==Path('/etc/resolv.conf').read_bytes()
    report=dict(cases=rows,input=wine_app.executable(raw),verified=['Winsock IPv4 and IPv6 TCP/UDP denied',
        'guest device and host home paths absent','setup copies EXE','registry and file restored after lock',
        'encrypted state','separate prefixes','host route and DNS unchanged','no remaining sessions or scopes'])
    (OUT/'hardware.json').write_text(json.dumps(report,indent=2)+'\n')

if __name__=='__main__':main()
