"""Pin signed Ubuntu packages and extract data only. Never execute maintainer scripts."""
from pathlib import Path
import hashlib, io, json, re, subprocess, tarfile, urllib.request
from prepare_guest import ROOT, KEYRING

CACHE=ROOT/'.cache/gui-packages'
OUT=ROOT/'.cache/gui-root'
PIN=ROOT/'config/gui-ubuntu.json'
SIGNER='F6ECB3762474EDA9D21B7022871920D1991BC93C'

def sha(data): return hashlib.sha256(data).hexdigest()

def package_stanzas(index, only):
    # The full universe index is large. Retain only the requested records.
    wanted = None if only is None else {b'Package: '+name.encode()+b'\n' for name in only}
    with index.open('rb') as stream:
        stanza = []
        for line in stream:
            if line.startswith(b'Package: '):
                if stanza:
                    yield b''.join(stanza).decode()
                stanza = [line] if wanted is None or line in wanted else []
            elif stanza:
                stanza.append(line)
        if stanza:
            yield b''.join(stanza).decode()


def indexes(only=None):
    records={}
    proof=[]
    for suite in ('resolute','resolute-updates'):
        prefix=Path('/var/lib/apt/lists')/('kr.archive.ubuntu.com_ubuntu_dists_'+suite)
        rel=Path(str(prefix)+'_InRelease')
        r=subprocess.run(['gpgv','--status-fd','1','--keyring',str(KEYRING),str(rel)],capture_output=True,text=True,check=True)
        if '[GNUPG:] VALIDSIG '+SIGNER+' ' not in r.stdout: raise ValueError('signer')
        hashes=rel.read_text().split('SHA256:\n',1)[1].splitlines()
        for comp in ('main','universe'):
            index=Path(str(prefix)+'_'+comp+'_binary-amd64_Packages')
            h,n,_=next(l.split() for l in hashes if l.endswith(' '+comp+'/binary-amd64/Packages'))
            with index.open('rb') as f:
                if index.stat().st_size!=int(n) or hashlib.file_digest(f,'sha256').hexdigest()!=h:
                    raise ValueError('index hash')
            for entry in package_stanzas(index,only):
                fields=dict(l.split(': ',1) for l in entry.splitlines() if ': ' in l and not l.startswith(' '))
                if fields.get('Architecture') not in ('amd64','all'): continue
                fields['suite']=suite
                records[fields['Package']]=fields
            proof.append(dict(suite=suite,component=comp,inrelease_sha256=sha(rel.read_bytes()),packages_sha256=h,signature=r.stdout))
    return records,proof

def main():
    CACHE.mkdir(exist_ok=True)
    OUT.mkdir(exist_ok=True)
    names={p['Package'] for p in json.loads(PIN.read_text())} if PIN.exists() else None
    records,proof=indexes(names)
    if not PIN.exists():
        queue=['xvfb','x11-apps','x11-utils','xdotool','xfonts-base','xkb-data']
        selected={}
        while queue:
            name=queue.pop()
            if name in selected: continue
            r=records[name]
            selected[name]={k:r[k] for k in ('Package','Version','Filename','SHA256','Size','suite')}
            for part in (r.get('Depends','')+','+r.get('Pre-Depends','')).split(','):
                dep=re.split(r'\s|:',part.strip().split('|')[0])[0]
                # Documentation and package installation tools aren't guest runtime dependencies.
                if dep and dep not in ('man-db','debconf','perl','x11-common','ucf'):
                    queue.append(dep)
        PIN.write_text(json.dumps(list(selected.values()),indent=2)+'\n')
    results=[]
    for pin in json.loads(PIN.read_text()):
        r=records[pin['Package']]
        if any(r[k]!=pin[k] for k in pin): raise ValueError('pin changed')
        url='https://archive.ubuntu.com/ubuntu/'+pin['Filename']
        if not pin['Filename'].startswith('pool/') or '..' in pin['Filename']: raise ValueError('path')
        path=CACHE/Path(pin['Filename']).name
        if not path.exists():
            req=urllib.request.Request(url)
            with urllib.request.urlopen(req,timeout=45) as f:
                if f.geturl()!=url: raise ValueError('redirect')
                data=f.read(int(pin['Size'])+1)
            if len(data)!=int(pin['Size']) or sha(data)!=pin['SHA256']: raise ValueError('download')
            path.write_bytes(data)
        data=path.read_bytes()
        if len(data)!=int(pin['Size']) or sha(data)!=pin['SHA256']: raise ValueError('cache')
        blob=subprocess.run(['dpkg-deb','--fsys-tarfile',str(path)],capture_output=True,check=True).stdout
        with tarfile.open(fileobj=io.BytesIO(blob)) as tar:
            for m in tar:
                name=m.name.removeprefix('./')
                if not name or name=='.': continue
                if name.startswith('/') or '..' in Path(name).parts: raise ValueError('archive path')
                if not name.startswith(('usr/','etc/','lib/','lib64/','bin/')): continue
                if any((OUT/p).is_symlink() for p in Path(name).parents if str(p)!='.'): raise ValueError('archive ancestor')
                dest=OUT/name
                if m.isdir(): dest.mkdir(parents=True,exist_ok=True)
                elif m.isfile():
                    if m.size>64*1024**2: continue  # Optional GPU drivers are not shipped in the GUI image.
                    dest.parent.mkdir(parents=True,exist_ok=True)
                    if dest.is_symlink(): dest.unlink()
                    dest.write_bytes(tar.extractfile(m).read())
                    dest.chmod(m.mode & 0o777 & ~0o022)
                elif m.issym():
                    dest.parent.mkdir(parents=True,exist_ok=True)
                    if not dest.exists() and not dest.is_symlink(): dest.symlink_to(m.linkname)
                elif m.islnk():
                    target=OUT/m.linkname.removeprefix('./')
                    if target.is_file() and not target.is_symlink():
                        dest.parent.mkdir(parents=True,exist_ok=True)
                        dest.write_bytes(target.read_bytes())
        print(pin['Package'],'verified',flush=True)
        results.append(dict(**pin,url=url))
    (ROOT/'docs/evidence/gui-supply.json').write_text(json.dumps(dict(metadata=proof,packages=results),indent=2)+'\n')

if __name__=='__main__': main()
