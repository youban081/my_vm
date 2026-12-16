from pathlib import Path
import sys,tempfile,time
from vault import Vault
from apps import install,AppRun
with tempfile.TemporaryDirectory() as t:
    v=Vault(Path(t)/'vault');v.unlock('Synthetic GUI password',create=True)
    install(v,'gui.sh',b'#!/bin/sh\necho starting\n/usr/bin/xmessage -geometry 300x160+0+0 -buttons OK:0 "Guest offline GUI"\necho finished\n',gui=True)
    r=AppRun(v,'gui.sh')
    while r.session.process.poll() is None:
        f=r.session.frame()
        if f:
            Path('.cache/gui-frame.bin').write_bytes(f)
            print('frame',r.session.frames,len(set(f)),flush=True)
            r.session.send((1|(20<<8)|(148<<17)).to_bytes(4,'little') if r.session.frames>=5 else bytes(4))
        time.sleep(.03)
    try:print(r.finish(v))
    except Exception as e:
        print(type(e).__name__,e)
        print(r.session.raw)
        sys.exit(1)
    finally:v.lock()
