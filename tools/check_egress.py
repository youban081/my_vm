"""Reject external tunnel modes before opening a socket or booting a guest."""
import json
import subprocess
from unittest.mock import patch
from analysis import ROOT, VM, Session
from apps import AppRun


def main():
    if not __debug__:raise RuntimeError('assertions required')
    for args in (['secure-egress'],['__secure-egress-v1','00'*26]):
        result=subprocess.run([VM,*args],stdin=subprocess.DEVNULL,capture_output=True,timeout=3)
        assert result.returncode==1 and not result.stdout and not result.stderr
    with patch('socket.socketpair',side_effect=AssertionError('unexpected endpoint')), \
         patch('subprocess.Popen',side_effect=AssertionError('unexpected launch')):
        policy={'policy':b'EGR1'+bytes(16),'tunnel_fd':0}
        for call in (lambda:Session(data=b'#!/bin/sh\nexit 0\n',profile=bytes(32),egress=policy),
                     lambda:AppRun(None,'test',egress=policy)):
            try:call()
            except ValueError as exc:assert str(exc)=='internet egress disabled'
            else:raise AssertionError('egress accepted')
    evidence=dict(cli_refused=True,internal_helper_refused=True,session_refused=True,
                  vault_app_refused=True,external_traffic_tested=False)
    (ROOT/'docs/evidence/wine-compat/egress-disabled.json').write_text(json.dumps(evidence,indent=2)+'\n')
    print(evidence)


if __name__=='__main__':main()
