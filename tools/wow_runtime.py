"""Add verified PE32 modules and WoW64 bridges to the offline Wine filesystem."""
import hashlib
import json
from pathlib import Path
import re
import shutil
import subprocess
import tarfile
import tempfile
from check_wine_image import PIN, resources
from prepare_wine_packages import CACHE, NAMES, PINS, ROOT, indexes, verify
from wine_runtime import LIB, PE, SEEDS, IMAGE

OUT=ROOT/'docs/evidence/wow'
GUEST=ROOT/'guest/analysis'
PE32=LIB+'/i386-windows/'
BRIDGES={'wow64.dll','wow64cpu.dll','wow64win.dll'}


def digest(path):
    with path.open('rb') as f:
        return hashlib.file_digest(f,'sha256').hexdigest()


def build():
    records,proof=indexes(NAMES)
    pins=json.loads(PINS.read_text())
    if tuple(p['Package'] for p in pins)!=NAMES or digest(IMAGE)!=PIN:
        raise ValueError('unverified Wine base')
    for pin in pins:
        if any(records[pin['Package']][k]!=v for k,v in pin.items()):raise ValueError('package index mismatch')
        path=CACHE/Path(pin['Filename']).name
        if path.is_symlink() or not verify(path,pin):raise ValueError('package hash')
    OUT.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=ROOT/'.cache') as temp:
        work=Path(temp)
        out=work/'base'
        subprocess.run(['unsquashfs','-no-progress','-processors','1','-d',out,IMAGE],check=True)
        for p in [out,*out.rglob('*')]:
            if p.is_symlink():raise ValueError('unexpected Wine link')
            if p.is_dir():p.chmod(0o755)
        (out/PE32).mkdir()
        available=set()
        for pin in pins:
            if pin['Package'] not in ('libwine','libz-mingw-w64'):continue
            path=CACHE/Path(pin['Filename']).name
            with subprocess.Popen(['dpkg-deb','--fsys-tarfile',path],stdout=subprocess.PIPE) as proc:
                with tarfile.open(fileobj=proc.stdout,mode='r|',stream=True) as tar:
                    for m in tar:
                        if not m.isfile():continue
                        n=Path(m.name)
                        if str(n)=='usr/i686-w64-mingw32/lib/zlib1.dll':dest=out/PE32/'zlib1.dll'
                        elif str(n.parent)+'/'==PE and n.name in BRIDGES:dest=work/n.name
                        elif str(n.parent)+'/'==PE32 and n.name.endswith(('.dll','.exe','.drv','.tlb','.sys')):
                            dest=work/n.name
                        else:continue
                        if not re.fullmatch(r'[a-zA-Z0-9._+-]+',n.name) or m.size>64*1024**2:raise ValueError('module')
                        with tar.extractfile(m) as src,dest.open('xb') as f:shutil.copyfileobj(src,f)
                        available.add(n.name)
                proc.stdout.read()
                if proc.wait():raise ValueError('package read')
        if not BRIDGES.issubset(available):raise ValueError('missing WoW64 bridge')
        queue=list(SEEDS)+list(BRIDGES)
        linked=[]
        while queue:
            name=queue.pop().lower()
            if name not in available or name=='zlib1.dll':continue
            is_bridge=name in BRIDGES
            dest=out/(PE if is_bridge else PE32)/name
            if dest.exists():continue
            src=work/name
            if not is_bridge:
                deps=subprocess.run(['objdump','-p',src],capture_output=True,check=True).stdout
                queue.extend(x.decode() for x in re.findall(rb'DLL Name: ([^\s]+)',deps))
            subprocess.run(['objcopy','--strip-debug','--strip-unneeded',src,dest],check=True)
            dest.chmod(0o555)
            if not is_bridge and name.endswith('.dll') and dest.stat().st_size>100000:
                kinds=resources(dest.read_bytes(),pe32=True)
                if 24 not in kinds and all(t<2**31 for t in kinds):linked.append(name)
        (out/PE32/'zlib1.dll').chmod(0o555)
        for n in ('kernel32.dll','ntdll.dll','winex11.drv','rundll32.exe','ws2_32.dll','user32.dll'):
            if not (out/PE32/n).is_file():raise ValueError(n)
        # The allowlist lives inside the verified, read-only image.
        (out/'shared32').write_text(''.join(n+'\n' for n in sorted(linked)))
        (out/'shared32').chmod(0o444)
        sq=work/'wow.sqfs'
        subprocess.run(['mksquashfs',out,sq,'-noappend','-all-root','-no-xattrs','-processors','2','-mem','64M',
                        '-comp','xz','-b','131072','-all-time','1','-mkfs-time','1','-no-progress'],check=True)
        files={str(p.relative_to(out)):digest(p) for p in sorted(out.rglob('*')) if p.is_file()}
        base=json.loads((GUEST/'wine-runtime.json').read_text())
        if any(files[n]!=h for n,h in base['files'].items()):raise ValueError('Wine base changed')
        data=dict(files=files,sha256=digest(sq),size=sq.stat().st_size,base_sha256=PIN,linked32=sorted(linked))
        sq.replace(ROOT/'.cache/wow.sqfs')
        (GUEST/'wow-runtime.json').write_text(json.dumps(data,indent=2)+'\n')
        (OUT/'supply.json').write_text(json.dumps(dict(metadata=proof,packages=pins,verified=True),indent=2)+'\n')
        print('Added',len(files)-len(base['files']),'files. Size:',data['size'])


if __name__=='__main__':build()
