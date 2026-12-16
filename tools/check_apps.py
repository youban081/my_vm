"""Offline invariants plus optional single-VM tests using only local synthetic fixtures."""
from pathlib import Path
from unittest.mock import patch
import hashlib
import json
import secrets
import subprocess
import sys
import tempfile
import unittest

import apps
from analysis import ROOT, Session
from vault import APP, Vault, InvalidTag

SH = b'#!/bin/sh\n'
SCRIPT = SH + b'''test "$HOME" = /home/app && test "$PWD" = "$HOME" || exit 3
test ! -e /dev/vda && test ! -w /etc/session && test ! -e /tmp/old || exit 4
echo volatile >/tmp/old
value=new
if [ -f .data ]; then IFS= read -r value < .data || exit 5; fi
printf '%s\\n' "$value"
if IFS= read -r update; then
    printf '%s\\n' "$update" > .data || exit 6
    case "$update" in
        fail) exit 9 ;;
        hang) while :; do :; done ;;
        overflow) echo x > 'bad/name' 2>/tmp/error; echo y > 'bad name' ;;
        clear) : > .data ;;
    esac
fi
exit 0
'''


class Storage(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.v = Vault(self.root/'private')
        self.addCleanup(self.v.lock)
        self.password = secrets.token_urlsafe(20)
        self.v.unlock(self.password, create=True)

    def reopen(self):
        self.v.lock()
        self.v.unlock(self.password)

    def test_install_snapshot_without_launch_and_catalog_coexistence(self):
        self.v.save_note('app.txt', 'ordinary')
        path = self.root/'app.txt'
        path.write_bytes(SCRIPT)
        with patch('subprocess.Popen', side_effect=AssertionError('host execution')):
            apps.install_path(self.v,path)
        path.write_bytes(SH)
        self.reopen()
        self.assertEqual(apps.load(self.v,path.name),(SCRIPT,b''))
        self.assertEqual(self.v.read_small(path.name),b'ordinary')
        with self.assertRaises(FileExistsError):
            apps.install_path(self.v,path)
        for name in ('../app', 'bad/name', '\x00'):
            with self.assertRaises(ValueError):
                apps.install(self.v, name, SCRIPT)
        for data in (b'MZ', SH+b'\0', SCRIPT.ljust(65537,b'x')):
            with self.assertRaises(ValueError):
                apps.install(self.v, 'x',data)
        with self.assertRaises(ValueError):
            self.v.export(APP+path.name, self.root/'out')
        with self.assertRaises(ValueError):
            self.v.read_small(APP+path.name)
        for f in self.v.path.iterdir():
            self.assertNotIn(b'app.txt', f.read_bytes())
            self.assertNotIn(SCRIPT, f.read_bytes())
        self.v.remove(APP+path.name)
        self.reopen()
        self.assertEqual(self.v.read_small(path.name),b'ordinary')
        self.assertNotIn(APP+path.name,self.v.items)

    def test_packet_limits(self):
        def entry(name, data=b''):
            return apps.ENTRY.pack(len(name),len(data))+name+data
        valid = entry(b'.x',b'\0a')
        self.assertEqual(apps.validate(valid),1)
        self.assertEqual(apps.validate(entry(b'x',bytes(32762))),1)
        for bad in [b'X',valid*2,valid[:-1],bytes(32769),entry(b'x',bytes(32763)),
                    b''.join(entry(bytes([97+i])) for i in range(9))] + [
                    entry(n) for n in (b'',b'.',b'..',b'/etc',b'a/b',b'a\0b',b'a'*64,b'\\',b'\xff')]:
            with self.assertRaises(ValueError):
                apps.validate(bad)
        f = apps.HEADER.pack(b'OUT1',3)+b'out'+valid
        for packet in (f[:10],f[:5],f[:-1],b'APP1'+f[4:],apps.HEADER.pack(b'OUT1',8193)+bytes(8193)):
            with self.assertRaises(ValueError):
                apps.unpack(packet,b'OUT1',8192)
        self.assertEqual(apps.unpack(f,b'OUT1',8192),(b'out',valid))
        self.assertEqual(apps.plain_output(b'\0\x1b[31m\xff'), '��[31m�')

    def test_app_virtual_identity_persists_and_separates_copies(self):
        apps.install(self.v, 'copy1', SCRIPT)
        apps.install(self.v, 'copy2', SCRIPT)
        c1, s1, id1 = apps.load_profile(self.v, 'copy1')
        c2, s2, id2 = apps.load_profile(self.v, 'copy2')
        self.assertEqual((c1, s1), (SCRIPT, b''))
        self.assertEqual((c2, s2), (SCRIPT, b''))
        self.assertEqual((len(id1), len(id2)), (24, 24))
        self.assertNotEqual(id1, id2)
        self.reopen()
        _, _, id1_after = apps.load_profile(self.v, 'copy1')
        _, _, id2_after = apps.load_profile(self.v, 'copy2')
        self.assertEqual(id1, id1_after)
        self.assertEqual(id2, id2_after)
        # Legacy LNX1 packages remain readable and reject malformed zero identities.
        self.v.put_app('legacy', apps.HEADER.pack(b'LNX1', len(SCRIPT)) + SCRIPT)
        self.assertEqual(apps.load_profile(self.v, 'legacy'), (SCRIPT, b'', None))
        with self.assertRaises(ValueError):
            apps.check_identity(bytes(24))

    def test_tamper_stale_or_unverified_never_commits(self):
        apps.install(self.v,'a',SCRIPT)
        with patch.object(apps,'Session') as start:
            session=start.return_value
            session.stopping=False
            report=dict(status='complete',host=dict(disposal='confirmed',worker_peak_bytes=1,elapsed_ms=1),
                        input=apps.describe(SCRIPT),guest=dict(exit_code=0,signal=None))
            session.finish.return_value=report
            for case in ('lock','stale','cancel','verify','malformed','commit-failure'):
                run=apps.AppRun(self.v,'a')
                session.app_reply=apps.HEADER.pack(b'OUT1',0)+apps.ENTRY.pack(1,1)+b'ab'
                session.stopping=case=='cancel'
                report['host']['disposal']='unknown' if case=='verify' else 'confirmed'
                if case=='lock':
                    self.reopen()
                if case=='stale':
                    self.v.remove(APP+'a')
                    apps.install(self.v,'a',SCRIPT)
                if case=='malformed':
                    session.app_reply=session.app_reply[:-1]
                if case=='commit-failure':
                    with patch('os.replace',side_effect=OSError('disk full')), self.assertRaises(OSError):
                        run.finish(self.v)
                else:
                    with self.assertRaises(ValueError):
                        run.finish(self.v)
                self.reopen()
                self.assertEqual(apps.load(self.v,'a'),(SCRIPT,b''))
            path=self.v.path/self.v.items[APP+'a'][0]
            data=path.read_bytes()
            path.write_bytes(data[:-1]+bytes([data[-1]^1]))
            start.reset_mock()
            with self.assertRaises(InvalidTag):
                apps.AppRun(self.v,'a')
            start.assert_not_called()


def live():
    from check_analysis import clean, state
    from prepare_ext2 import EXPECTED
    if not __debug__:
        raise RuntimeError('assertions required')
    clean()
    base=state/'linux-ext2-v1.img'
    rows=[]
    with tempfile.TemporaryDirectory() as tmp:
        root=Path(tmp)
        vault=Vault(root/'folder')
        pw=secrets.token_urlsafe(24)
        vault.unlock(pw,create=True)
        def verify():
            clean()
            assert hashlib.sha256(base.read_bytes()).hexdigest()==EXPECTED
        def check(case,name,expected,line='',exit_code=0):
            run=apps.AppRun(vault,name,line)
            r=run.finish(vault)
            assert r['exit_code']==exit_code and r['success']==(exit_code==0), (case,r)
            assert r.pop('output')==expected, case
            rows.append(dict(case=case,**r))
            verify()

        for name in ('a','b'):
            apps.install(vault,name,SCRIPT)
        check('first','a','new\n','alpha-1234567890\n')
        check('separate-home','b','new\n','beta\n')
        vault.lock()
        for f in vault.path.iterdir():
            assert b'alpha-1234567890' not in f.read_bytes()
        vault.unlock(pw)
        check('reopen','a','alpha-1234567890\n')
        check('other','b','beta\n')
        rev=vault.items['app/a'][0]
        check('rollback','a','alpha-1234567890\n','fail\n',9)
        for case in ('overflow','hang'):
            run=apps.AppRun(vault,'a',case+'\n')
            if case=='hang':
                import time
                time.sleep(.25)
                run.session.stop()
            try:
                run.finish(vault)
            except ValueError:
                pass
            else:
                raise AssertionError(case)
            verify()
            assert vault.items['app/a'][0]==rev
        check('unchanged','a','alpha-1234567890\n')
        assert vault.items['app/a'][0]==rev
        r=Session(data=SH+b'test ! -e /home/app && test ! -e .data\n').finish()
        assert r['guest']['exit_code']==0 and r['host']['disposal']=='confirmed'
        verify()
        apps.install(vault,'max',(SH+b'read x; printf "%s" "$x" > value; printf OK\n#').ljust(65536,b'x'))
        check('max-code-input','max','OK','z'*4095+'\n')
        check('max-code-restore','max','OK','x\n')
        apps.install(vault,'files',SH+b'''set -e
mkdir /tmp/d
touch /tmp/d/x
ls /tmp/d
echo data > a
cp a b
rm a /tmp/d/x
rmdir /tmp/d
mv b c
cat c
/bin/sh -c 'test -s c'
''')
        check('file-commands','files','x\ndata\n')
        dest=root/'guest-only'
        subprocess.run(['/usr/bin/gcc','-Os','-s','-x','c','-o',dest,'-'],check=True,input=b"""
#include <stdio.h>
#include <unistd.h>
#include <string.h>
int main(void) {
 if (getuid()!=65534 || !access("/dev/vda",F_OK)) return 1;
 char b[32762]={0};
 if (!access("x",F_OK)) {
    FILE *f=fopen("x","rb");
    if (!f || fread(b,1,sizeof b,f)!=sizeof b || b[0]!=1 || b[32761]!=2 || fclose(f)) return 2;
    if (unlink("x")) return 3;
    puts("deleted"); return 0;
 }
 b[0]=1; b[32761]=2;
 FILE *f=fopen("x","wb");
 if (!f || fwrite(b,1,sizeof b,f)!=sizeof b || fclose(f)) return 4;
 memset(b,'z',8192);
 return fwrite(b,1,8192,stdout)!=8192;
}
""")
        dest.chmod(0o600)
        apps.install_path(vault,dest)
        check('elf-full-home-output',dest.name,'z'*8192)
        assert rows[-1]['state_bytes']==32768
        check('elf-binary-delete',dest.name,'deleted\n')
        assert rows[-1]['state_bytes']==0
        bad=[]
        for test,op in {
                'symlink':'symlink("/etc/session","x")',
                'hardlink':'close(creat("x",0600)) || link("x","y")',
                'directory':'mkdir("x",0700)',
                'fifo':'mkfifo("x",0600)',
                'too-many':'0',
                'too-large':'ftruncate(creat("x",0600),32763)',
                'long-output':'ftruncate(1,8193)'}.items():
            extra='for(char x[2]="a";x[0]<106;++x[0]) if(close(creat(x,0600))) return 1;' if test=='too-many' else ''
            source=('#include <unistd.h>\n#include <fcntl.h>\n#include <sys/stat.h>\nint main(void){'+extra+'return ('+op+')? 1:0;}')
            subprocess.run(['/usr/bin/gcc','-Os','-s','-x','c','-o',dest,'-'],input=source.encode(),check=True)
            dest.chmod(0o600)
            apps.install(vault,test,dest.read_bytes())
            run=apps.AppRun(vault,test)
            try:
                run.finish(vault)
            except ValueError:
                bad.append(test)
            else:
                raise AssertionError(test)
            verify()
            assert not apps.load(vault,test)[1]
        vault.lock()
    print(json.dumps(dict(cases=rows,rejected=bad,guest_mib=18,rollback_on_bad_name=True,cancel=True,
                          one_shot_separate=True,base_unchanged=True,pending_sessions=0,remaining_scopes=0),indent=2))


if __name__=='__main__':
    if sys.argv[1:]==['--live']:
        live()
    else:
        unittest.main(verbosity=2)
