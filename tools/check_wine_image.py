"""Read only the fixed Wine build image. Never parse a user-supplied library here."""
import hashlib
import json
from pathlib import Path
import re
import struct
import subprocess
import tempfile

from generate_sbom import ROOT, sha256_file

OUT=ROOT/'docs/evidence/wine-compat'
PIN='cf7b02c76936fb4d623f069a241b6f2c02ff038fd65c554dac275102a477f73f'


def resources(data, *, pe32=False):
    # Wine setupapi/fakedll.c registers RT_MANIFEST or WINE_REGISTRY.
    # Exclude every named resource as well as manifests from the optimization.
    offset=struct.unpack_from('<I',data,60)[0]
    if data[offset:offset+6]!=(b"PE\0\0\x4c\x01" if pe32 else b'PE\0\0\x64\x86'):raise ValueError('builtin architecture')
    sections=offset+24+struct.unpack_from('<H',data,offset+20)[0]
    rva,size=struct.unpack_from('<II',data,offset+24+(96 if pe32 else 112)+16)
    if not rva and not size:return []
    for i in range(struct.unpack_from('<H',data,offset+6)[0]):
        pos=sections+40*i
        base,length,raw=struct.unpack_from('<III',data,pos+12)
        if base<=rva and rva+size<=base+length and raw+length<=len(data):
            root=raw+rva-base
            count=sum(struct.unpack_from('<HH',data,root+12))
            if 16+8*count>size:raise ValueError('resource directory')
            return [struct.unpack_from('<I',data,root+16+8*j)[0] for j in range(count)]
    raise ValueError('missing resources')


def main():
    guest=ROOT/'guest/analysis'
    manifest=json.loads((guest/'wine-manifest.json').read_text())
    runtime=json.loads((guest/'wine-runtime.json').read_text())
    image=ROOT/'.cache/wine.sqfs'
    if sha256_file(image)!=PIN or runtime['sha256']!=PIN or manifest['files']['wine.sqfs']!=PIN:
        raise ValueError('review changed Wine image before reusing builtin allowlist')
    kernel=json.loads((ROOT/'docs/evidence/wine-kernel-build.json').read_text())
    config=Path(kernel['configuration_path'])
    settings=['# CONFIG_INET is not set','# CONFIG_NETDEVICES is not set','# CONFIG_SWAP is not set',
              'CONFIG_UNIX=y','CONFIG_PROC_PAGE_MONITOR=y','CONFIG_SECCOMP=y','CONFIG_SECCOMP_FILTER=y']
    if (sha256_file(config)!=kernel['configuration_sha256'] or kernel['kernel_sha256']!=manifest['kernel_sha256']
            or not set(settings).issubset(config.read_text().splitlines())):raise ValueError('kernel policy')
    headers=(guest/'wine.h').read_text().split('modules[]={',1)[1].split('};',1)[0]
    names=re.findall(r'"([a-z0-9_]+\.dll)"',headers)
    if len(set(names))!=len(names) or len(names)!=20:raise ValueError('builtin list')
    folder='usr/lib/x86_64-linux-gnu/wine/x86_64-windows'
    checks={}
    with tempfile.TemporaryDirectory() as td:
        root=Path(td)/'fixed'
        subprocess.run(['unsquashfs','-processors','1','-no-progress','-d',root,image,
                        *(folder+'/'+n for n in names)],check=True,stdout=subprocess.DEVNULL)
        for name in names:
            rel=folder+'/'+name
            data=(root/rel).read_bytes()
            if hashlib.sha256(data).hexdigest()!=runtime['files'][rel]:raise ValueError('builtin changed')
            kinds=resources(data)
            if 24 in kinds or any(x>=2**31 for x in kinds):raise ValueError('needs registration')
            checks[name]={'bytes':len(data),'resource_types':kinds}
    locale='usr/lib/locale/C.utf8/LC_CTYPE'
    tool=Path('/usr/bin/localedef')
    installed=Path('/')/locale
    if sha256_file(installed)!=manifest['files'][locale]:raise ValueError('generated CTYPE differs')
    evidence=dict(kernel=settings,kernel_sha256=manifest['kernel_sha256'],initrd_sha256=manifest['initrd_sha256'],
                  wine_sqfs_sha256=PIN,guest_mib=manifest['guest_mib'],builtins=checks,
                  builtin_bytes=sum(p['bytes'] for p in checks.values()),
                  locale_sha256=sha256_file(installed),localedef_sha256=sha256_file(tool),
                  locale_packages=subprocess.check_output(['dpkg-query','-W','libc-bin','locales'],text=True).splitlines())
    (OUT/'image.json').write_text(json.dumps(evidence,indent=2)+'\n')
    print('Wine kernel, locale and',len(checks),'shared builtins verified')
    if (guest/'wow-manifest.json').exists():
        check_wow(guest,installed,tool)


def check_wow(guest,installed,tool):
    manifest=json.loads((guest/'wow-manifest.json').read_text())
    runtime=json.loads((guest/'wow-runtime.json').read_text())
    image=ROOT/'.cache/wow.sqfs'
    wow_pin=runtime['sha256']
    if (sha256_file(image)!=wow_pin or manifest['files']['wow.sqfs']!=wow_pin
            or runtime['base_sha256']!=PIN):
        raise ValueError('WoW64 image digest mismatch')
    kernel=json.loads((ROOT/'docs/evidence/wow-kernel-build.json').read_text())
    config=Path(kernel['configuration_path'])
    settings=['# CONFIG_INET is not set','# CONFIG_NETDEVICES is not set','# CONFIG_SWAP is not set',
              'CONFIG_UNIX=y','CONFIG_PROC_PAGE_MONITOR=y','CONFIG_IA32_EMULATION=y',
              '# CONFIG_MODIFY_LDT_SYSCALL is not set','CONFIG_SECCOMP=y','CONFIG_SECCOMP_FILTER=y']
    if (sha256_file(config)!=kernel['configuration_sha256'] or kernel['kernel_sha256']!=manifest['kernel_sha256']
            or not set(settings).issubset(config.read_text().splitlines())):
        raise ValueError('WoW64 kernel policy')
    folder32='usr/lib/x86_64-linux-gnu/wine/i386-windows'
    folder64='usr/lib/x86_64-linux-gnu/wine/x86_64-windows'
    bridges=('wow64.dll','wow64cpu.dll','wow64win.dll')
    names=runtime['linked32']
    if not names or len(set(names))!=len(names):raise ValueError('linked32 list')
    checks={}
    with tempfile.TemporaryDirectory() as td:
        root=Path(td)/'fixed'
        subprocess.run(['unsquashfs','-processors','1','-no-progress','-d',root,image,'shared32',
                        *(folder32+'/'+n for n in names),folder32+'/zlib1.dll',
                        *(folder64+'/'+b for b in bridges)],check=True,stdout=subprocess.DEVNULL)
        shared_text=(root/'shared32').read_text()
        if shared_text!=''.join(n+'\n' for n in sorted(names)):raise ValueError('shared32 mismatch')
        if hashlib.sha256(shared_text.encode()).hexdigest()!=runtime['files']['shared32']:
            raise ValueError('shared32 digest')
        for b in bridges:
            rel=folder64+'/'+b
            if hashlib.sha256((root/rel).read_bytes()).hexdigest()!=runtime['files'][rel]:
                raise ValueError('bridge digest: '+b)
        zlib_rel=folder32+'/zlib1.dll'
        if hashlib.sha256((root/zlib_rel).read_bytes()).hexdigest()!=runtime['files'][zlib_rel]:
            raise ValueError('zlib32 digest')
        for name in names:
            rel=folder32+'/'+name
            data=(root/rel).read_bytes()
            if hashlib.sha256(data).hexdigest()!=runtime['files'][rel]:raise ValueError('builtin32 changed')
            kinds=resources(data,pe32=True)
            if 24 in kinds or any(x>=2**31 for x in kinds):raise ValueError('builtin32 needs registration')
            checks[name]={'bytes':len(data),'resource_types':kinds}
    if sha256_file(installed)!=manifest['files']['usr/lib/locale/C.utf8/LC_CTYPE']:
        raise ValueError('WoW64 CTYPE differs')
    out=ROOT/'docs/evidence/wow'
    out.mkdir(exist_ok=True)
    evidence=dict(kernel=settings,kernel_sha256=manifest['kernel_sha256'],initrd_sha256=manifest['initrd_sha256'],
                  wow_sqfs_sha256=wow_pin,base_wine_sqfs_sha256=PIN,guest_mib=manifest['guest_mib'],
                  bridges=list(bridges),builtins32=checks,builtin32_bytes=sum(p['bytes'] for p in checks.values()),
                  locale_sha256=sha256_file(installed),localedef_sha256=sha256_file(tool))
    (out/'image.json').write_text(json.dumps(evidence,indent=2)+'\n')
    print('WoW64 kernel, bridges and',len(checks),'shared 32-bit builtins verified')


if __name__=='__main__':main()
