"""Only generated inert inputs. Build a tiny guest executable and never run it locally."""
import hashlib
import json
import socket
import subprocess
import sys
from pathlib import Path
import tempfile
import time
from analysis import Session, ROOT, VM, snapshot
from check_analysis import clean, state

SCRIPT = b'#!/bin/sh\n'


def main():
    if not __debug__:
        raise RuntimeError('enable assertions')
    clean()
    base = state/'linux-ext2-v1.img'
    digest = hashlib.sha256(base.read_bytes()).hexdigest()
    results = []
    with tempfile.TemporaryDirectory() as tmp:
        dest = Path(tmp)/'return23'
        subprocess.run(['/usr/bin/gcc','-Os','-s','-x','c','-o',dest,'-'],
                       input=b'int main(void) { return 23; }\n',check=True)
        dest.chmod(0o600)
        elf = snapshot(dest)
        net_dest = Path(tmp)/'net_attempt'
        subprocess.run(
            ['/usr/bin/gcc','-Os','-s','-x','c','-o',net_dest,'-'],
            input=b'#include <sys/socket.h>\nint main(void){int s=socket(AF_INET,SOCK_STREAM,0);return s<0?42:0;}\n',
            check=True,
        )
        net_dest.chmod(0o600)
        net_elf = snapshot(net_dest)
        cases = [
            ('shell',SCRIPT+b'echo "A4 1 1 ubuntu 2604"\necho hello > file\nexit 17\n',17),
            ('decoy_copy',SCRIPT+b'cat /decoy > /tmp/copied\nexit 0\n',0),
            ('bg_orphan',SCRIPT+b'(while :; do :; done) &\nexit 0\n',0),
            ('net_attempt',net_elf,42),
            ('fresh_root',SCRIPT+b'test ! -e /tmp/file && test ! -e /dev/vda && test ! -e /dev/dri && test ! -e /dev/snd && test ! -w /etc/session\n',0),
            ('elf',elf,23),
            ('max_size',(SCRIPT+b'exit 7\n#').ljust(65536,b'a'),7),
            ('invalid_elf',elf[:64],None),
            ('cancel',SCRIPT+b'while :; do :; done\n',None),
            ('cpu_bound',SCRIPT+b'while :; do :; done\n',None),
            ('relaunch',SCRIPT+b'exit 0\n',0),
        ]
        for case, data, code in cases:
            run=Session(data=data)
            if case=='cancel':
                time.sleep(.15)
                run.stop()
            r=run.finish()
            host=r['host']
            assert host['disposal']=='confirmed', (case,r)
            assert r['input']['sha256']==hashlib.sha256(data).hexdigest()
            assert r['assessment']['verdict']=='unknown'
            if case=='cancel':
                assert r['status']=='cancelled' and not r['guest']['events']
            elif case=='invalid_elf':
                assert r['status']=='incomplete' and not r['guest']['events']
            elif case=='cpu_bound':
                assert r['status']=='incomplete' or r['guest']['signal'] in (9,24),r
            else:
                assert r['status']=='complete' and r['guest']['exit_code']==code,(case,r)
                assert r['guest']['events'][8]['value']==int(case in ('shell', 'decoy_copy'))
                assert len(r['guest']['events'])==18
                beh = r['guest']['behavior']
                if case == 'shell':
                    assert beh['fs_writes'] >= 1 and beh['file_ops'] >= 1 and not beh['decoy_copied'] and beh['reaped_descendants'] == 0, beh
                elif case == 'decoy_copy':
                    assert beh['fs_writes'] >= 1 and beh['file_ops'] >= 1 and beh['decoy_copied'] and 'decoy_content_copied' in r['assessment']['signals'], r
                elif case == 'bg_orphan':
                    assert beh['reaped_descendants'] >= 1 and beh['spawns'] >= 1 and 'background_processes_reaped' in r['assessment']['signals'] and 'process_spawned' in r['assessment']['signals'], r
                elif case == 'net_attempt':
                    assert beh['net_ops'] >= 1 and 'network_syscall_attempted' in r['assessment']['signals'], r
                elif case == 'relaunch':
                    assert beh['fs_writes'] == 0 and beh['fs_deletes'] == 0 and beh['net_ops'] == 0 and not beh['decoy_copied'] and beh['reaped_descendants'] == 0, beh
            assert hashlib.sha256(base.read_bytes()).hexdigest()==digest
            clean()
            results.append(dict(case=case,status=r['status'],exit=r['guest'].get('exit_code'),
                                signal=r['guest'].get('signal'),size=len(data),
                                worker_peak_bytes=host.get('worker_peak_bytes'),
                                elapsed_ms=host.get('elapsed_ms'),disk=host.get('disk'),
                                disposed=True,base_unchanged=True))
        script=Path(tmp)/'synthetic.sh'
        script.write_bytes(cases[0][1])
        out = subprocess.check_output([sys.executable,ROOT/'tools/analysis.py','--file',script,'--json'],timeout=20)
        report=json.loads(out)
        assert report['guest']['exit_code']==17 and b'synthetic.sh' not in out and b'echo hello' not in out
        clean()
        for malformed in [b'MZ',SCRIPT+b'\x00',SCRIPT.ljust(65537,b'a')]:
            a,b=socket.socketpair(socket.AF_UNIX,socket.SOCK_SEQPACKET)
            with a,b:
                a.send(malformed)
                raw=subprocess.run([VM,'secure-file'],stdin=b,capture_output=True,timeout=10)
                assert raw.returncode and not raw.stdout and b'A4_VALID' not in raw.stderr
            clean()
    (ROOT/'docs/evidence/apps/modes-file-report.json').write_bytes(out)
    print(json.dumps(dict(cases=results,cli_report=True,invalid_packets_rejected=3,remaining_scopes=0,
                          pending_sessions=0),indent=2))


if __name__ == '__main__':
    main()
