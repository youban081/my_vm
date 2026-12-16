"""Reproducible local build correction for the signed Linux source, CONFIG_INET=n only."""
from pathlib import Path
import hashlib,json
from prepare_guest import ROOT

BEFORE='ed1e018da1f8e53e63cb257bbe11df904f276fbeb49703ee5000e23dd6792c96'
AFTER='69b73313e91c80da0fad9b6d4640dec6ff6391a9f31ce39f304fc6e4e41c9efa'

def apply(source):
    p=source/'net/core/request_sock.c'
    data=p.read_bytes();h=hashlib.sha256(data).hexdigest()
    if h==BEFORE:
        data=b'#ifdef CONFIG_INET\n'+data+b'\n#endif /* CONFIG_INET */\n'
        if hashlib.sha256(data).hexdigest()!=AFTER:raise ValueError('kernel patch mismatch')
        p.write_bytes(data)
    elif h!=AFTER:raise ValueError('unexpected kernel source change')
    report=dict(path='net/core/request_sock.c',reason='TCP-only request socket helper must not be linked when CONFIG_INET=n',before=BEFORE,after=AFTER)
    (ROOT/'docs/evidence/gui-kernel-patch.json').write_text(json.dumps(report,indent=2)+'\n')
