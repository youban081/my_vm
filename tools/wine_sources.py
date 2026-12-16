"""Resolve the exact Ubuntu Wine source inputs. Only --fetch can use the network."""
import argparse
import hashlib
import json
import lzma
from pathlib import Path
import re
import subprocess
import tempfile
import tarfile
import urllib.request

from prepare_guest import ROOT, APT_LISTS, KEYRING
from prepare_gui_packages import SIGNER, indexes
from prepare_wine_packages import NoRedirect, PINS

CACHE = ROOT / '.cache/license-sources'
LOCK = ROOT / 'config/wine-sources.json'
EVIDENCE = ROOT / 'docs/evidence/licenses'
ARCHIVE = 'https://archive.ubuntu.com/ubuntu/'
INDEX = 'universe/source/Sources.xz'
KEY_PACKAGE='pool/universe/d/debian-keyring/debian-keyring_2026.03.25_all.deb'
KEY_HASH='9ee111802aae599e6cf243df45906f69c53a563de231aabc4d3945b445007c58'
ALLOWED = {'wine':'pool/universe/w/wine', 'libz-mingw-w64':'pool/universe/libz/libz-mingw-w64'}


def digest(path):
    with path.open('rb') as f:
        return hashlib.file_digest(f, 'sha256').hexdigest()


def verify(path, size, sha):
    if path.is_symlink() or not path.is_file() or path.stat().st_size != size or digest(path) != sha:
        raise ValueError(f'unverified source file: {path.name}')


def obtain(relative, size, sha, fetch):
    if (not re.fullmatch(r'[a-zA-Z0-9._+~/-]+',relative) or '..' in relative or
            (relative!=KEY_PACKAGE and not relative.startswith(('dists/resolute/universe/source/', *[d+'/' for d in ALLOWED.values()])))
            or not 1 <= size <= 256*1024**2 or not re.fullmatch('[0-9a-f]{64}',sha)):
        raise ValueError('unexpected source URL or bounds')
    path = CACHE / Path(relative).name
    if not path.exists() and fetch:
        CACHE.mkdir(parents=True,exist_ok=True)
        url = ARCHIVE + relative
        print('Pinned',url,size,sha,flush=True)
        with tempfile.TemporaryDirectory(dir=CACHE) as tmp:
            dest = Path(tmp)/'part'
            with urllib.request.build_opener(NoRedirect).open(url,timeout=80) as src, dest.open('xb') as out:
                if src.geturl()!=url or src.status!=200:
                    raise ValueError('source origin')
                left=size+1
                while left and (block:=src.read(min(1024**2,left))):
                    out.write(block)
                    left-=len(block)
            verify(dest,size,sha)
            dest.replace(path)
    verify(path,size,sha)
    return path


def signed_index(fetch):
    release=APT_LISTS/'kr.archive.ubuntu.com_ubuntu_dists_resolute_InRelease'
    result=subprocess.run(['gpgv','--status-fd','1','--keyring',KEYRING,release],
                          capture_output=True,text=True,check=True)
    if '[GNUPG:] VALIDSIG '+SIGNER+' ' not in result.stdout:
        raise ValueError('unexpected archive signer')
    lines=release.read_text().split('SHA256:\n',1)[1].splitlines()
    sha,n,_=next(line.split() for line in lines if line.endswith(' '+INDEX))
    path=obtain('dists/resolute/'+INDEX,int(n),sha,fetch)
    return path,dict(signer=SIGNER,inrelease_sha256=digest(release),sources_sha256=sha,
                     size=int(n),url=ARCHIVE+'dists/resolute/'+INDEX)


def resolve(path):
    pins=json.loads(PINS.read_text())
    records,_=indexes({p['Package'] for p in pins}|{'debian-keyring'})
    rec=records['debian-keyring']
    if (rec['Filename'],rec['SHA256'],rec['Size'],rec['Version'])!=(KEY_PACKAGE,KEY_HASH,'33406180','2026.03.25'):
        raise ValueError('unverified Debian keyring package')
    required={}
    for pin in pins:
        rec=records[pin['Package']]
        if pin['suite']!='resolute' or any(rec[k]!=v for k,v in pin.items()):
            raise ValueError('binary index mismatch')
        src=rec.get('Source',rec['Package']).split()[0]
        required.setdefault((src,rec['Version']),[]).append(rec['Package'])
    result=[]
    with lzma.open(path,'rt') as f:
        for line in f:
            if not line.startswith('Package: '):continue
            name=line.split()[1]
            if name not in ALLOWED:continue
            fields={}
            for row in f:
                if not row.strip():break
                if row.startswith(' '):fields[key]+='\n'+row.strip()
                else:
                    key,_,value=row.partition(':')
                    fields[key]=value.strip()
            version=fields['Version']
            if (name,version) not in required:continue
            if fields['Directory']!=ALLOWED[name]:raise ValueError('unexpected source directory')
            files=[]
            for row in fields['Checksums-Sha256'].strip().splitlines():
                sha,n,fn=row.split()
                if not re.fullmatch(r'[a-zA-Z0-9._+~-]+',fn) or '..' in fn:
                    raise ValueError('source name')
                files.append(dict(path=fields['Directory']+'/'+fn,size=int(n),sha256=sha))
            if not any(p['path'].endswith('.dsc') for p in files) or not any('.orig.tar.' in p['path'] for p in files):
                raise ValueError('incomplete source record')
            result.append(dict(source=name,version=version,binaries=sorted(required.pop((name,version))),files=files))
    if required or {p['source'] for p in result}!=set(ALLOWED):
        raise ValueError(f'unresolved source packages {required}')
    return result


# Issuer fingerprints from the archive-authenticated .dsc files, fixed before key lookup.
SIGNERS = {'wine':'883FEC247A03BE63B70FD5F920FB053CAF9559CF',
           'libz-mingw-w64':'9CF557FE13CB90CA2AEF1D2080D302F5886D839C'}


def debian_key(fetch):
    package=obtain(KEY_PACKAGE,33406180,KEY_HASH,fetch)
    with tempfile.TemporaryDirectory(dir=CACHE) as tmp:
        ring=Path(tmp)/'debian.gpg'
        with subprocess.Popen(['dpkg-deb','--fsys-tarfile',package],stdout=subprocess.PIPE) as proc:
            with tarfile.open(fileobj=proc.stdout,mode='r|') as archive:
                for member in archive:
                    if member.name=='./usr/share/keyrings/debian-keyring.pgp' and member.isfile():
                        ring.write_bytes(archive.extractfile(member).read())
            proc.stdout.read()
            if proc.wait() or not ring.exists():raise ValueError('Debian keyring not found')
        return subprocess.run(['gpg','--batch','--no-options','--homedir',tmp,'--no-autostart',
            '--no-default-keyring','--keyring',ring,'--armor','--export-options','export-minimal',
            '--export','79D9C58C50D6B5AA65D530C1759778A9A36B494F'],capture_output=True,check=True).stdout


def verify_upload(pkg, fetch):
    fpr=SIGNERS[pkg['source']]
    key=CACHE/(fpr+'.asc')
    url='https://keyserver.ubuntu.com/pks/lookup?op=get&search=0x'+fpr
    if pkg['source']=='libz-mingw-w64':
        url=ARCHIVE+KEY_PACKAGE
        raw=debian_key(fetch)
    elif not key.exists() and fetch:
        with urllib.request.build_opener(NoRedirect).open(url,timeout=30) as response:
            if response.geturl()!=url or response.status!=200:raise ValueError('key origin')
            raw=response.read(2**21+1)
    else:
        raw=key.read_bytes()
    if len(raw)>2**21 or not raw.startswith(b'-----BEGIN PGP PUBLIC KEY BLOCK-----'):
        raise ValueError('key format')
    dsc=CACHE/next(Path(f['path']).name for f in pkg['files'] if f['path'].endswith('.dsc'))
    with tempfile.TemporaryDirectory(dir=CACHE) as tmp:
        gpg=['gpg','--homedir',tmp,'--no-options','--batch','--no-autostart']
        show=subprocess.run([*gpg,'--with-colons','--show-keys'],input=raw,capture_output=True,check=True)
        fingerprints=[l.split(':')[9] for l in show.stdout.decode().splitlines() if l.startswith('fpr:')]
        if fpr not in fingerprints:raise ValueError('wrong signing key')
        ring=Path(tmp)/'uploader.gpg'
        subprocess.run([*gpg,'--dearmor','-o',ring],input=raw,check=True)
        result=subprocess.run(['gpgv','--homedir',tmp,'--keyring',ring,'--status-fd','1',dsc],
                              capture_output=True,text=True,check=True)
        valid=next(l for l in result.stdout.splitlines() if l.startswith('[GNUPG:] VALIDSIG '+fpr+' '))
        if any(tag in result.stdout for tag in ('BADSIG','REVKEYSIG','EXPSIG','EXPKEYSIG','ERRSIG')):
            raise ValueError('invalid or expired signature: '+result.stdout)
    rows=dsc.read_text().split('Checksums-Sha256:\n',1)[1].split('\nFiles:',1)[0].splitlines()
    checks={tuple(r.split()) for r in rows if r.startswith(' ')}
    expected={(x['sha256'],str(x['size']),Path(x['path']).name) for x in pkg['files'] if not x['path'].endswith('.dsc')}
    if checks!=expected:raise ValueError('upload checksums differ from signed archive')
    if not key.exists():key.write_bytes(raw)
    return dict(package=pkg['source'],fingerprint=fpr,status=valid,key_url=url,key_sha256=hashlib.sha256(raw).hexdigest())


def main():
    cli=argparse.ArgumentParser(description=__doc__)
    cli.add_argument('--fetch',action='store_true')
    cli.add_argument('--pin',action='store_true',help='create missing source manifest only')
    args=cli.parse_args()
    index,proof=signed_index(args.fetch)
    packages=resolve(index)
    lock=dict(index=proof,packages=packages)
    if args.pin and not LOCK.exists():
        with LOCK.open('x') as f:json.dump(lock,f,indent=2);f.write('\n')
    if json.loads(LOCK.read_text())!=lock:raise ValueError('review changed source pins')
    for pkg in packages:
        for item in pkg['files']:
            obtain(item['path'],item['size'],item['sha256'],args.fetch)
    signatures=[verify_upload(pkg,args.fetch) for pkg in packages]
    EVIDENCE.mkdir(exist_ok=True,parents=True)
    (EVIDENCE/'sources.json').write_text(json.dumps(dict(archive=proof,signatures=signatures,
        lock_sha256=digest(LOCK),debian_keyring_sha256=KEY_HASH,files=sum(len(pkg['files']) for pkg in packages)),indent=2)+'\n')
    print('Ubuntu archive and uploader signatures verified. All pinned SHA-256 checks passed.')


if __name__=='__main__':main()
