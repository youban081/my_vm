"""Assemble stripped Wine x64 libraries on read-only SquashFS for the isolated guest."""
import hashlib
import json
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
from prepare_wine_packages import ROOT, SRC, CACHE, PINS, verify

IMAGE=ROOT/'.cache/wine.sqfs'
LIB='usr/lib/x86_64-linux-gnu/wine'
PE=LIB+'/x86_64-windows/'
# Win32 UI, COM, installer and common C runtime components plus import closure.
SEEDS="""newdev.dll wevtsvc.dll actxprxy.dll comcat.dll mscms.dll wtsapi32.dll apisetschema.dll atl.dll atl100.dll atl110.dll atlthunk.dll wmilib.sys wineboot.exe winedevice.exe rundll32.exe services.exe explorer.exe cmd.exe
reg.exe regedit.exe regsvr32.exe rpcss.exe conhost.exe start.exe msiexec.exe
plugplay.exe svchost.exe winemenubuilder.exe dllhost.exe notepad.exe
msi.dll cabinet.dll advpack.dll urlmon.dll wininet.dll ws2_32.dll winhttp.dll
ntdll.dll kernelbase.dll kernel32.dll winex11.drv win32u.dll gdi32.dll user32.dll
gdi32full.dll shell32.dll comctl32.dll comdlg32.dll uxtheme.dll bcrypt.dll bcryptprimitives.dll
ole32.dll oleaut32.dll combase.dll rpcrt4.dll imm32.dll setupapi.dll sechost.dll
msvcrt.dll ucrtbase.dll advapi32.dll crypt32.dll version.dll nsi.dll winmm.dll
ntoskrnl.exe mountmgr.sys win32k.sys winebus.sys winedevice.exe nsiproxy.sys
msvcp140.dll vcruntime140.dll vcruntime140_1.dll msvcp120.dll msvcr120.dll
riched20.dll riched32.dll msftedit.dll gdiplus.dll windowscodecs.dll shcore.dll
wintrust.dll rsaenh.dll cryptbase.dll secur32.dll userenv.dll oleacc.dll
msxml3.dll stdole2.tlb stdole32.tlb winspool.drv mpr.dll dwrite.dll msimg32.dll
dwmapi.dll aclui.dll iphlpapi.dll shfolder.dll propsys.dll winemac.drv
winbrand.dll msacm32.dll mswsock.dll wsock32.dll dnsapi.dll winver.exe""".split()

def build():
    for p in json.loads(PINS.read_text()):
        if not verify(CACHE/Path(p['Filename']).name,p):raise ValueError('package mismatch')
    if not (SRC/LIB/'wine').is_file():
        # A compact development checkout may have discarded the extracted tree.
        from prepare_wine_packages import main as extract_verified
        extract_verified()
    with tempfile.TemporaryDirectory(dir=ROOT/'.cache') as td:
        out=Path(td)
        def copy(name,src=None):
            path=out/name
            path.parent.mkdir(parents=True,exist_ok=True)
            shutil.copyfile(src or SRC/name,path)
            path.chmod(0o555)
        for name in ('wine','wineserver'):
            copy(LIB+'/'+name)
        for folder in ('usr/share/wine',LIB+'/x86_64-unix'):
            for path in sorted((SRC/folder).rglob('*')):
                if path.suffix=='.so' and path.stem not in {
                    'ntdll','win32u','winex11','bcrypt','crypt32','dwrite','mountmgr','ws2_32',
                    'dnsapi','nsiproxy','netapi32','secur32','msv1_0','winspool','localspl'
                }:continue
                if path.is_file():copy(str(path.relative_to(SRC)))
        copy(PE+'zlib1.dll',SRC/'usr/x86_64-w64-mingw32/lib/zlib1.dll')
        queue=SEEDS.copy()
        while queue:
            name=PE+queue.pop().lower()
            source=SRC/name
            if (out/name).exists() or not source.is_file():continue
            deps=subprocess.run(['objdump','-p',source],capture_output=True,check=True).stdout
            queue.extend(x.decode() for x in re.findall(rb'DLL Name: ([^\s]+)',deps))
            if source.read_bytes()[:2]==b'MZ':
                subprocess.run(['objcopy','--strip-debug','--strip-unneeded',source,out/name],check=True)
                (out/name).chmod(0o555)
            else:copy(name)
        out.chmod(0o755)
        subprocess.run(['mksquashfs',out,IMAGE,'-noappend','-all-root','-no-xattrs','-processors','2','-mem','64M','-comp','xz','-b','131072','-all-time','1','-mkfs-time','1','-no-progress'],check=True)
        files={str(p.relative_to(out)):hashlib.sha256(p.read_bytes()).hexdigest() for p in sorted(out.rglob('*')) if p.is_file()}
        data=dict(files=files,sha256=hashlib.sha256(IMAGE.read_bytes()).hexdigest(),size=IMAGE.stat().st_size)
        (ROOT/'guest/analysis/wine-runtime.json').write_text(json.dumps(data,indent=2)+'\n')

if __name__=='__main__':build()
