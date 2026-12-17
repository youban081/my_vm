"""Build a deterministic notice archive from verified inputs, without package installation."""
import hashlib
import io
import json
from pathlib import Path
import re
import shutil
import subprocess
import tarfile
import tempfile
import tomllib
import zipfile

from prepare_gui_packages import ROOT, SIGNER, indexes
from prepare_guest import verify_metadata
from generate_sbom import load_cargo_lock, verify_kernel_provenance, verify_runtime_artifacts
import wine_sources

OUTPUT=ROOT/'licenses/THIRD_PARTY.zip'
SOURCE_OUTPUT=wine_sources.CACHE/'my-vm-wine-sources.zip'
EVIDENCE=ROOT/'docs/evidence/licenses'
MAX_TEXT=2*1024*1024


def sha(data):
    return hashlib.sha256(data).hexdigest()


def archive_entry(z,name,data):
    if not re.fullmatch(r'[a-zA-Z0-9_+./~-]+',name) or name.startswith('/') or '..' in name or name in z.NameToInfo:
        raise ValueError('unsafe or repeated archive entry')
    info=zipfile.ZipInfo(name)
    info.external_attr=0o100644<<16
    if isinstance(data,Path):
        info.file_size=data.stat().st_size
        info.compress_type=zipfile.ZIP_STORED if name.endswith('.xz') else zipfile.ZIP_DEFLATED
        with data.open('rb') as src, z.open(info,'w') as dest:
            shutil.copyfileobj(src,dest,1024**2)
    else:
        z.writestr(info,data,compress_type=zipfile.ZIP_DEFLATED)


def read_text(tar,member):
    if not member.isfile() or not 0<member.size<=MAX_TEXT:
        raise ValueError('notice type or size: '+member.name)
    with tar.extractfile(member) as f:
        data=f.read()
    if not data.strip() or b'\0' in data: raise ValueError('invalid license file')
    return data


def packages():
    inputs={group:json.loads((ROOT/f'config/{group}-ubuntu.json').read_text()) for group in ('gui','wine','guest-tls')}
    records,_=indexes({pkg['Package'] for pins in inputs.values() for pkg in pins})
    items={}
    def add(name,version,path,checksum):
        if path.is_symlink() or wine_sources.digest(path)!=checksum:
            raise ValueError('package hash: '+name)
        if name in items and items[name][:2]!=(version,checksum):
            raise ValueError('conflicting binary versions')
        items[name]=(version,checksum,path)
    for group in ('gui','wine','guest-tls'):
        for pkg in inputs[group]:
            name=pkg['Package']
            if any(records[name][k]!=v for k,v in pkg.items()):
                raise ValueError('archive metadata mismatch')
            add(name,pkg['Version'],ROOT/f'.cache/{group}-packages'/Path(pkg['Filename']).name,pkg['SHA256'])
    base=json.loads((ROOT/'config/analysis-ubuntu.json').read_text())
    base.extend(p for p in tomllib.loads((ROOT/'config/guest-sources.toml').read_text())['packages']
                if p['name']=='busybox-static')
    for pkg in base:
        verify_metadata(pkg,SIGNER)
        add(pkg['name'],pkg['version'],ROOT/'.cache/guest-downloads'/Path(pkg['filename']).name,pkg['sha256'])
    return items


def debian_notices(items):
    docs,aliases,common={},{},{}
    for pkg,(_,_,path) in sorted(items.items()):
        with subprocess.Popen(['dpkg-deb','--fsys-tarfile',path],stdout=subprocess.PIPE) as proc:
            with tarfile.open(fileobj=proc.stdout,mode='r|',stream=True) as tar:
                for member in tar:
                    name=member.name.removeprefix('./')
                    if name==f'usr/share/doc/{pkg}/copyright' and member.isfile():
                        docs[pkg]=read_text(tar,member)
                    elif name==f'usr/share/doc/{pkg}' and member.issym():
                        aliases[pkg]=Path(member.linkname).name
                    elif name.startswith('usr/share/common-licenses/') and member.isfile() and pkg=='base-files':
                        common[Path(name).name]=read_text(tar,member)
            proc.stdout.read()
            if proc.wait():raise ValueError('deb read failure')
    for name,target in aliases.items():
        if target in docs:docs[name]=docs[target]
    if items.keys()-docs.keys():raise ValueError('missing copyright: '+repr(items.keys()-docs.keys()))
    if not {'LGPL-2.1','GPL-2','GPL-3','Apache-2.0'}.issubset(common):raise ValueError('common licenses missing')
    return docs,common


def build():
    subprocess.run(['/usr/bin/python3',ROOT/'tools/wine_sources.py'],check=True)
    items=packages()
    docs,common=debian_notices(items)
    groups=[]
    texts={}
    def add(label,version,origin,checksum,files):
        refs=[]
        for name,data in sorted(files.items()):
            h=sha(data)
            texts[h]=data
            refs.append(dict(title=name,sha256=h,bytes=len(data)))
        if not refs:raise ValueError('no licenses: '+label)
        groups.append(dict(name=label,version=version,origin=origin,sha256=checksum,documents=refs))
    source_lock=json.loads(wine_sources.LOCK.read_text())
    wine=next(p for p in source_lock['packages'] if p['source']=='wine')
    orig=next(p for p in wine['files'] if '.orig.tar.' in p['path'])
    with tarfile.open(wine_sources.CACHE/Path(orig['path']).name,'r|xz',stream=True) as tar:
        wanted={'LICENSE','COPYING.LIB','LICENSE.OLD','AUTHORS'}
        upstream={}
        for member in tar:
            name=member.name.removeprefix('wine-10.0/')
            if name in wanted:
                upstream[name]=read_text(tar,member)
                if upstream.keys()==wanted:break
        if upstream.keys()!=wanted:raise ValueError('incomplete Wine license set')
    add('Wine',wine['version'],'upstream',orig['sha256'],upstream)
    kernel=verify_kernel_provenance()
    archive=ROOT/'.cache/minimal-kernel'/Path(kernel['archive']).name
    if wine_sources.digest(archive)!=kernel['sha256']:raise ValueError('kernel archive')
    with tarfile.open(archive,'r|xz',stream=True) as tar:
        files={}
        for member in tar:
            name=member.name.removeprefix('linux-'+kernel['version']+'/')
            if name=='COPYING' or (name.startswith('LICENSES/') and member.isfile()):
                files[name]=read_text(tar,member)
    if not {'COPYING','LICENSES/preferred/GPL-2.0','LICENSES/exceptions/Linux-syscall-note'}.issubset(files):
        raise ValueError('kernel licenses')
    add('Linux',kernel['version'],'upstream',kernel['sha256'],files)
    upstream_tls = ROOT / 'config/guest-tls-upstream.json'
    if upstream_tls.exists():
        u = json.loads(upstream_tls.read_text())
        u_archive = ROOT / '.cache/guest-tls-packages' / u['archive']
        if wine_sources.digest(u_archive) != u['sha256']:
            raise ValueError('mbedtls upstream archive hash')
        lic_path = ROOT / '.cache/guest-tls-root/usr/share/doc/mbedtls/LICENSE'
        add('Mbed TLS', u['version'], 'upstream', u['sha256'], {'LICENSE': lic_path.read_bytes()})
    add('Common licenses',items['base-files'][0],'base-files',items['base-files'][1],common)
    for name,(version,checksum,_) in sorted(items.items()):
        add(name,version,'Ubuntu',checksum,{'copyright':docs[name]})
    _,crates=load_cargo_lock()
    for pkg in crates:
        prefix=pkg['name']+'-'+pkg['version']
        path=Path.home()/'.cargo/registry/cache/index.crates.io-1949cf8c6b5b557f'/(prefix+'.crate')
        if wine_sources.digest(path)!=pkg['checksum']:raise ValueError('crate hash: '+prefix)
        with tarfile.open(path,'r:gz') as tar:
            files={Path(m.name).name:read_text(tar,m) for m in tar
                   if m.isfile() and re.fullmatch(re.escape(prefix)+r'/(LICENSE|COPYING|NOTICE|COPYRIGHT)[a-zA-Z0-9._-]*',m.name)}
        add(pkg['name'],pkg['version'],'Cargo',pkg['checksum'],files)
    index=json.dumps(groups,ensure_ascii=False,indent=2).encode()
    data=io.BytesIO()
    with zipfile.ZipFile(data,'w') as z:
        archive_entry(z,'index.json',index)
        archive_entry(z,'README.md',(ROOT/'licenses/README.md').read_bytes())
        for h,body in sorted(texts.items()):archive_entry(z,'texts/'+h+'.txt',body)
    OUTPUT.parent.mkdir(exist_ok=True)
    runtime=verify_runtime_artifacts()
    with tempfile.TemporaryDirectory(dir=OUTPUT.parent) as notices_tmp, tempfile.TemporaryDirectory(dir=SOURCE_OUTPUT.parent) as tmp:
        candidate=Path(notices_tmp)/OUTPUT.name
        candidate.write_bytes(data.getvalue())
        source=Path(tmp)/SOURCE_OUTPUT.name
        with zipfile.ZipFile(source,'w') as z:
            for pkg in source_lock['packages']:
                for record in pkg['files']:
                    fn=Path(record['path']).name
                    source_file=wine_sources.CACHE/fn
                    wine_sources.verify(source_file,record['size'],record['sha256'])
                    archive_entry(z,fn,source_file)
            for path in ('config/wine-ubuntu.json','config/wine-sources.json','tools/wine_runtime.py',
                         'tools/wow_runtime.py','tools/prepare_wine_packages.py','tools/prepare_gui_packages.py',
                         'tools/prepare_guest.py','guest/analysis/wine-runtime.json','guest/analysis/wow-runtime.json',
                         'docs/evidence/licenses/sources.json','licenses/README.md'):
                archive_entry(z,path,(ROOT/path).read_bytes())
        source.replace(SOURCE_OUTPUT)
        candidate.replace(OUTPUT)
    audit=dict(notice_sha256=sha(data.getvalue()),notice_bytes=len(data.getvalue()),ubuntu_inputs=len(items),
               cargo_inputs=len(crates),groups=len(groups),unique_texts=len(texts),
               source_archive_sha256=wine_sources.digest(SOURCE_OUTPUT),source_archive_bytes=SOURCE_OUTPUT.stat().st_size,
               runtime_artifacts=runtime,distribution_approved=False)
    (EVIDENCE/'audit.json').write_text(json.dumps(audit,indent=2)+'\n')
    (ROOT/'tools/notice_hash.py').write_text('# Generated by build_notices.py\nNOTICE_SHA256 = '+repr(audit['notice_sha256'])+'\n')
    print(len(groups),'groups,',len(texts),'unique notices,',len(data.getvalue()),'compressed bytes')


if __name__=='__main__':build()
