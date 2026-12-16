"""Signed Ubuntu metadata first, then pinned downloads and data-only extraction."""
import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import tarfile
import urllib.request
from prepare_gui_packages import ROOT, indexes, SIGNER

PINS = ROOT/'config/wine-ubuntu.json'
CACHE = ROOT/'.cache/wine-packages'
SRC = ROOT/'.cache/wine-root'
NAMES = ('wine64','wine-common','libz-mingw-w64','libwine')

class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args):
        raise ValueError('unexpected mirror redirect')

def verify(path, pin):
    with path.open('rb') as f:
        return path.stat().st_size == int(pin['Size']) and hashlib.file_digest(f,'sha256').hexdigest() == pin['SHA256']

def main():
    records, proof = indexes(NAMES)
    pins = [{k:records[n][k] for k in ('Package','Version','Filename','SHA256','Size','suite')} for n in NAMES]
    if not PINS.exists():
        PINS.write_text(json.dumps(pins,indent=2)+'\n')
    if pins != json.loads(PINS.read_text()):
        raise ValueError('signed archive changed, review pins')
    CACHE.mkdir(exist_ok=True)
    SRC.mkdir(exist_ok=True)
    results=[]
    for pin in pins:
        name = pin['Filename']
        if not name.startswith(('pool/universe/w/wine/','pool/universe/libz/libz-mingw-w64/')) or '..' in name:
            raise ValueError('archive path')
        url = 'https://archive.ubuntu.com/ubuntu/' + name
        path = CACHE / Path(name).name
        if not path.exists():
            tmp = path.with_suffix('.part')
            with urllib.request.build_opener(NoRedirect).open(url,timeout=90) as f, tmp.open('wb') as out:
                if f.geturl()!=url or f.status!=200:
                    raise ValueError('download source')
                left=int(pin['Size'])+1
                while left and (chunk:=f.read(min(1024**2,left))):
                    out.write(chunk)
                    left-=len(chunk)
            if not verify(tmp,pin):
                raise ValueError('download hash')
            tmp.replace(path)
        if not verify(path,pin):
            raise ValueError('cache hash')
        print(pin['Package'],pin['SHA256'],'verified',flush=True)
        with subprocess.Popen(['dpkg-deb','--fsys-tarfile',path],stdout=subprocess.PIPE) as proc:
            with tarfile.open(fileobj=proc.stdout,mode='r|') as tar:
                for m in tar:
                    member = Path(m.name)
                    if member.is_absolute() or '..' in member.parts:
                        raise ValueError('archive member')
                    if not m.isfile() or not str(member).startswith('usr/'):
                        continue
                    if str(member).startswith(('usr/lib/x86_64-linux-gnu/wine/i386-windows/', 'usr/i686-w64-mingw32/')):
                        continue
                    dest = SRC / member
                    if dest.is_symlink() or any(p.is_symlink() for p in dest.parents):
                        raise ValueError('symlink')
                    dest.parent.mkdir(parents=True, exist_ok=True)
                    with tar.extractfile(m) as src, dest.open('wb') as out:
                        shutil.copyfileobj(src,out)
            proc.stdout.read()
            if proc.wait(): raise ValueError('dpkg-deb')
        results.append(dict(**pin,url=url))
    (ROOT/'docs/evidence/wine/supply.json').write_text(json.dumps(dict(signer=SIGNER,metadata=proof,packages=results),indent=2)+'\n')

if __name__ == '__main__':
    main()
