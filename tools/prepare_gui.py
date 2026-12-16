"""Build a separate signed-package X11 guest, without enabling a virtual NIC."""
from pathlib import Path
import hashlib, json, lzma, os, re, stat, subprocess, tempfile
from prepare_guest import ROOT, newc, sha256
from prepare_analysis import packages

SRC=ROOT/'.cache/gui-root'
DEST=ROOT/'guest/minimal-linux/artifacts'

def main(wine=False, *, wow=False):
    if wow:wine=True
    files=packages()
    paths=['usr/bin/Xvfb','usr/bin/xcalc','usr/bin/xedit','usr/bin/xclock','usr/bin/xmessage','usr/bin/xdotool','usr/bin/xkbcomp']
    # xmessage is provided by x11-utils or x11-apps depending on the archive.
    if not (SRC/'usr/bin/xmessage').exists(): paths.remove('usr/bin/xmessage')
    if wine:
        # Generate just LC_CTYPE. Wine otherwise maps the Unix side to ASCII.
        with tempfile.TemporaryDirectory() as tmp:
            locale=Path(tmp)/'C.utf8'
            subprocess.run(['/usr/bin/localedef','--no-archive','-i','C','-f','UTF-8',locale],
                           env={'PATH':'/usr/bin','LC_ALL':'C'},check=True)
            ctype=(locale/'LC_CTYPE').read_bytes()
            if sha256(ctype)!='40680545df4f92443c15e7c6f51a7fdc9154ebedd9eff1ed5c48437039add365':
                raise ValueError('review changed C.UTF-8 data')
            files['usr/lib/locale/C.utf8/LC_CTYPE']=ctype
        paths=['usr/bin/Xvfb','usr/bin/xkbcomp']+['usr/lib/x86_64-linux-gnu/'+n for n in (
            'libgcc_s.so.1','libunwind.so.8','libXrender.so.1','libXcursor.so.1','libXrandr.so.2','libXinerama.so.1',
            'libXi.so.6','libXxf86vm.so.1','libXtst.so.6','libfontconfig.so.1','libfreetype.so.6')]
        files.update({'etc/passwd':b'root:x:0:0:root:/root:/bin/sh\napp:x:65534:65534:app:/tmp/user:/bin/sh\n',
                      'etc/group':b'root:x:0:\napp:x:65534:\n',
                      'etc/fonts/fonts.conf':b'<fontconfig><dir>/usr/share/wine/fonts</dir><cachedir>/tmp/fonts</cachedir></fontconfig>'})
    queue=list(paths);seen=set()
    while queue:
        name=queue.pop()
        if name in seen:continue
        seen.add(name)
        path=SRC/name
        if path.is_symlink():
            target=os.readlink(path)
            path=SRC/(target.lstrip('/') if target.startswith('/') else str(Path(name).parent/target))
        data=path.read_bytes(); files[name]=data
        if data.startswith(b'\x7fELF'):
            output=subprocess.run(['readelf','-d',str(path)],capture_output=True,text=True,check=True).stdout
            for lib in re.findall(r'NEEDED.*\[([^\]]+)\]',output):
                if lib=='ld-linux-x86-64.so.2':continue
                target='usr/lib/x86_64-linux-gnu/'+lib
                if target not in seen: queue.append(target)
    for folder in ('usr/share/X11/xkb','usr/share/X11/app-defaults','usr/share/X11/locale/C','usr/lib/X11/xedit'):
        for path in sorted((SRC/folder).rglob('*')):
            if path.is_file() and not path.is_symlink():files[str(path.relative_to(SRC))]=path.read_bytes()
    for name in ('locale.alias','locale.dir','compose.dir'):
        files['usr/share/X11/locale/'+name]=(SRC/'usr/share/X11/locale'/name).read_bytes()
    for name in ('6x13.pcf.gz','cursor.pcf.gz'):
        path=SRC/'usr/share/fonts/X11/misc'/name
        files[str(path.relative_to(SRC))]=path.read_bytes()
    for path in sorted((SRC/'etc/X11/app-defaults').glob('*')):
        if path.is_file() and not path.is_symlink():files['usr/share/X11/app-defaults/'+path.name]=path.read_bytes()
    # A minimal, deterministic font catalogue avoids scanning unused packaged fonts.
    files['usr/share/fonts/X11/misc/fonts.dir']=b'2\n6x13.pcf.gz -misc-fixed-medium-r-normal--13-120-75-75-c-60-iso8859-1\ncursor.pcf.gz cursor\n'
    files['usr/share/fonts/X11/misc/fonts.alias']=b'fixed -misc-fixed-medium-r-normal--13-120-75-75-c-60-iso8859-1\n'
    flags=['-std=c23','-Os','-s','-fstack-protector-strong','-D_FORTIFY_SOURCE=3','-Wall','-Wextra','-Werror','-Wconversion','-Wshadow','-Wformat=2','-Wl,-z,relro,-z,now,--build-id=none']
    exe=ROOT/('.cache/wow-init' if wow else '.cache/wine-init' if wine else '.cache/gui-init')
    if wine:flags.append('-DWINE')
    if wow:flags.append('-DWOW')
    subprocess.run(['gcc',*flags,'-DGUI',str(ROOT/'guest/analysis/init.c'),'-o',str(exe),'-l:libX11.so.6','-l:libXtst.so.6'],check=True)
    files['init']=exe.read_bytes()
    commands=ROOT/'.cache/analysis-files'
    subprocess.run(['gcc',*flags,str(ROOT/'guest/analysis/files.c'),'-o',str(commands)],check=True)
    files.update({'usr/bin/files':commands.read_bytes(),'etc/session':b'pristine','decoy':b'SYNTHETIC\n','probe.sh':(ROOT/'guest/analysis/probe.sh').read_bytes()})
    directories={'dev','proc','tmp','etc','lower','state','merged','home','var','lib64','run'}
    if wine:
        directories.add('opt')
        for name in list(files):
            if name.startswith(('usr/lib/X11/xedit/','usr/share/X11/app-defaults/')):del files[name]
    for name in files:
        directories.update(str(p) for p in Path(name).parents if str(p)!='.')
    entries=[(d,stat.S_IFDIR|(0o1777 if d=='tmp' else 0o755),b'',0,0) for d in sorted(directories,key=lambda s:(s.count('/'),s))]
    entries.extend((name,stat.S_IFREG|0o555,data,0,0) for name,data in sorted(files.items()))
    for name,target in {'bin':'usr/bin','lib':'usr/lib','lib64/ld-linux-x86-64.so.2':'/usr/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2','etc/os-release':'/usr/lib/os-release','usr/bin/sh':'dash',**{'usr/bin/'+n:'files' for n in ('cat','ls','cp','mv','rm','mkdir','rmdir','touch')}}.items():
        entries.append((name,stat.S_IFLNK|0o777,target.encode(),0,0))
    entries.append(('dev/console',stat.S_IFCHR|0o600,b'',5,1))
    if wine:
        entries.extend([(p,stat.S_IFLNK|0o777,('/opt/'+p).encode(),0,0) for p in ('usr/share/wine','usr/lib/x86_64-linux-gnu/wine')])
        # Keep the compressed SquashFS in a separate uncompressed newc member.
        # The fixed X11 data is cached by content, never by timestamps.
        init=[e for e in entries if e[0]=='init']
        data=newc([e for e in entries if e[0]!='init'])
        cache=ROOT/'.cache'/('x11-'+sha256(data)+'.xz')
        if not cache.exists():
            cache.write_bytes(lzma.compress(data,check=lzma.CHECK_CRC32,filters=[{'id':lzma.FILTER_X86},{'id':lzma.FILTER_LZMA2,'dict_size':128*1024,'preset':6}]))
        sq_name='wow.sqfs' if wow else 'wine.sqfs'
        sq=(ROOT/'.cache'/sq_name).read_bytes()
        runtime=json.loads((ROOT/'guest/analysis'/('wow-runtime.json' if wow else 'wine-runtime.json')).read_text())
        if sha256(sq)!=runtime['sha256']:raise ValueError('runtime hash')
        # Review setupapi resource handling in the fixed system32/syswow64 link list on upgrade.
        from check_wine_image import PIN
        if (runtime['base_sha256'] if wow else runtime['sha256'])!=PIN:
            raise ValueError('review Wine builtins before updating the image')
        files[sq_name]=sq
        packed=cache.read_bytes()
        if lzma.decompress(packed,memlimit=8*1024**2)!=data:raise ValueError('X11 cache mismatch')
        payload=packed+newc(init+[(sq_name,stat.S_IFREG|0o400,sq,0,0)])
        kernel=json.loads((ROOT/'docs/evidence'/('wow-kernel-build.json' if wow else 'wine-kernel-build.json')).read_text())
        data=Path(kernel['kernel_path']).read_bytes()
        config=Path(kernel['configuration_path']).read_bytes()
        required=[b'# CONFIG_INET is not set',b'# CONFIG_NETDEVICES is not set']
        if wow:required+=[b'# CONFIG_SWAP is not set',b'CONFIG_IA32_EMULATION=y',b'# CONFIG_MODIFY_LDT_SYSCALL is not set']
        if (sha256(data)!=kernel['kernel_sha256'] or sha256(config)!=kernel['configuration_sha256']
            or not all(x in config.splitlines() for x in required)
            or len(payload)>(48 if wow else 32)*1024**2):raise ValueError('Wine image policy')
        if wow:
            (DEST/'vmlinuz-wow').write_bytes(data);(DEST/'wow.cpio.xz').write_bytes(payload)
            (ROOT/'crates/backend-kvm/src/wow_hash.rs').write_text(f'pub const WOW_KERNEL_SHA256: &str = "{sha256(data)}";\npub const WOW_INITRD_SHA256: &str = "{sha256(payload)}";\n')
            report=dict(kernel_sha256=sha256(data),initrd_sha256=sha256(payload),initrd_bytes=len(payload),guest_mib=384,network_device=False,inet=False,ia32_emulation=True,files={p:sha256(b) for p,b in files.items()})
            (ROOT/'guest/analysis/wow-manifest.json').write_text(json.dumps(report,indent=2)+'\n')
            print('WoW64 image bytes',len(payload),'files',len(files))
            return
        (DEST/'vmlinuz-wine').write_bytes(data);(DEST/'wine.cpio.xz').write_bytes(payload)
        (ROOT/'crates/backend-kvm/src/wine_hash.rs').write_text(f'pub const WINE_KERNEL_SHA256: &str = "{sha256(data)}";\npub const WINE_INITRD_SHA256: &str = "{sha256(payload)}";\n')
        report=dict(kernel_sha256=sha256(data),initrd_sha256=sha256(payload),initrd_bytes=len(payload),guest_mib=168,network_device=False,inet=False,files={p:sha256(b) for p,b in files.items()})
        (ROOT/'guest/analysis/wine-manifest.json').write_text(json.dumps(report,indent=2)+'\n')
        print('Wine image bytes',len(payload),'files',len(files))
        return
    payload=lzma.compress(newc(entries),check=lzma.CHECK_CRC32,filters=[{'id':lzma.FILTER_X86},{'id':lzma.FILTER_LZMA2,'dict_size':128*1024,'preset':9}])
    kernel=json.loads((ROOT/'docs/evidence/gui-kernel-build.json').read_text())
    data=Path(kernel['kernel_path']).read_bytes();assert sha256(data)==kernel['kernel_sha256']
    assert '# CONFIG_INET is not set' in Path(kernel['configuration_path']).read_text()
    assert len(payload)<=24*1024**2
    (DEST/'vmlinuz-gui').write_bytes(data);(DEST/'gui.cpio.xz').write_bytes(payload)
    (ROOT/'crates/backend-kvm/src/gui_hash.rs').write_text(f'pub const GUI_KERNEL_SHA256: &str = "{sha256(data)}";\npub const GUI_INITRD_SHA256: &str = "{sha256(payload)}";\n')
    report=dict(kernel_sha256=sha256(data),initrd_sha256=sha256(payload),initrd_bytes=len(payload),guest_mib=64,network_device=False,inet=False,files={p:sha256(b) for p,b in files.items()})
    (ROOT/'guest/analysis/gui-manifest.json').write_text(json.dumps(report,indent=2)+'\n')
    print('GUI image bytes',len(payload),'files',len(files))

if __name__=='__main__':
    import argparse
    parser=argparse.ArgumentParser()
    parser.add_argument('--wine',action='store_true')
    parser.add_argument('--wow',action='store_true')
    args=parser.parse_args()
    main(args.wine,wow=args.wow)
