"""Private single-file Linux and Wine apps. Host code treats every guest file as opaque bytes."""
from pathlib import Path
import re
import secrets
import socket
import struct
import unicodedata
import wine_app

from analysis import Session, describe, snapshot
from vault import APP

HEADER = struct.Struct('<4sI')
LNX2 = struct.Struct('<4sI24s')
APP2 = struct.Struct('<4s24sI')
ENTRY = struct.Struct('<BI')
ID_BYTES = 24
MAX_STATE = 32768
GUI_STATE = 131072


def _host_identities():
    ids = set()
    for p in ('/etc/machine-id', '/var/lib/dbus/machine-id'):
        try:
            text = Path(p).read_text().strip().lower()
            if text:
                ids.add(text)
        except OSError:
            pass
    try:
        host = socket.gethostname().strip().lower()
    except OSError:
        host = ''
    return ids, host


def check_identity(identity):
    if not isinstance(identity, bytes) or len(identity) != ID_BYTES:
        raise ValueError('app identity length')
    if not any(identity[:16]) or not any(identity[16:]):
        raise ValueError('zero app identity')
    ids, host = _host_identities()
    if identity[:16].hex() in ids or f'vm-{identity[16:].hex()}' == host:
        raise ValueError('app identity collides with host')
    return identity


def new_identity():
    raw = bytearray(secrets.token_bytes(ID_BYTES))
    raw[6] = (raw[6] & 0x0f) | 0x40
    raw[8] = (raw[8] & 0x3f) | 0x80
    return check_identity(bytes(raw))


def validate(state, gui=False, *, wine=False, wow=False):
    if wow:wine=True
    if wine and not gui:raise ValueError("Wine requires GUI")
    max_state = wine_app.WOW_STATE if wow else wine_app.STATE if wine else GUI_STATE if gui else MAX_STATE
    if len(state) > max_state:
        raise ValueError('app quota')
    max_entries = wine_app.WOW_STATE_FILES if wow else 1024 if wine else 128 if gui else 8
    pos, names = 0, set()
    while pos < len(state):
        if len(names) >= max_entries or len(state)-pos < ENTRY.size:
            raise ValueError('app metadata')
        n, size = ENTRY.unpack_from(state, pos)
        pos += ENTRY.size
        name = bytes(state[pos:pos+n])
        pos += n + size
        if (pos > len(state) or (not 1<=len(name)<=240 if gui else not re.fullmatch(rb'[a-zA-Z0-9._-]{1,63}', name))
                or name in (b'.', b'..') or name in names):
            raise ValueError('invalid app file')
        if gui:
            try: text=name.decode('utf-8')
            except UnicodeError: raise ValueError('app filename encoding') from None
            if '\\' in text or any(unicodedata.category(c).startswith('C') for c in text): raise ValueError('app filename controls')
            if b'//' in name:raise ValueError('empty path component')
            if wine:
                if name not in (b'user.reg',b'userdef.reg',b'system.reg') and not name.startswith(b'drive_c/'):
                    raise ValueError('Wine storage root')
                if name.lower().split(b'/')[1:2] in ([b'windows'],[b'vm-input.exe']):
                    raise ValueError('Wine reserved path')
            parts=name.rstrip(b'/').split(b'/')
            if len(parts)>(16 if wine else 8) or any(p in (b'',b'.',b'..') for p in parts): raise ValueError('app path')
            if name.endswith(b'/') and size: raise ValueError('directory content')
            for i in range(1,len(parts)):
                if b'/'.join(parts[:i])+b'/' not in names: raise ValueError('missing parent')
            if (name.rstrip(b'/') in names or name.rstrip(b'/')+b'/' in names): raise ValueError('duplicate entry')
        names.add(name)
    return len(names)


def normalize_gui(state, *, wine=False, wow=False):
    validate(state,True,wine=wine,wow=wow)
    pos=0;entries=[]
    view=memoryview(state)
    while pos<len(state):
        start=pos
        n,size=ENTRY.unpack_from(state,pos);pos+=ENTRY.size
        name=bytes(state[pos:pos+n]);pos+=n
        pos+=size
        entries.append((name,view[start:pos]))
    if all(entries[i-1][0]<entries[i][0] for i in range(1,len(entries))):return state
    return b''.join(record for _,record in sorted(entries))


def unpack(packet, magic, limit, gui=False, *, wine=False, wow=False):
    if not packet or len(packet) < HEADER.size:
        raise ValueError('missing packet')
    tag, n = HEADER.unpack_from(packet)
    end = HEADER.size + n
    if tag != magic or n > limit or end > len(packet):
        raise ValueError('app packet')
    state = memoryview(packet)[end:] if wine else packet[end:]
    validate(state,gui,wine=wine,wow=wow)
    return packet[HEADER.size:end], state


def install(vault, name, code, *, gui=False, wine=False, wow=False):
    if wine or wow:
        info=wine_app.executable(code, wine_app.WOW_CODE, wow=True)
        use_wow = wow or info['kind']==4 or len(code)>wine_app.CODE
        vault.put_app(name,LNX2.pack(b'WIN2' if use_wow else b'WIN1',len(code),new_identity()),payloads=(code,))
        return info
    info = describe(code,1048576 if gui else 65536)
    identity = new_identity()
    vault.put_app(name, LNX2.pack(b'LNX3' if gui else b'LNX2', len(code), identity) + code)
    return info


def install_path(vault, path, *, gui=False):
    source = Path(path)
    if source.resolve().is_relative_to(vault.path.resolve()):
        raise ValueError('internal path')
    if source.suffix.lower()=='.exe':
        code=snapshot(source,wine_app.WOW_CODE,validator=lambda d,lim:wine_app.executable(d,lim,wow=True))
        return install(vault,source.name,code,wine=True)
    return install(vault, source.name, snapshot(source,1048576 if gui else 65536),gui=gui)


def load_profile(vault, name, raw=None, *, wine_views=False):
    if raw is None:raw = vault.get_app(name)
    if raw[:4] in (b'WIN1',b'WIN2'):
        is_wow = raw[:4]==b'WIN2'
        if len(raw)<LNX2.size:raise ValueError('Wine package header')
        _,n,identity=LNX2.unpack_from(raw)
        end=LNX2.size+n
        if end>len(raw):raise ValueError('Wine payload length')
        if wine_views:
            raw = memoryview(raw)
        code=raw[LNX2.size:end]
        wine_app.executable(code, wine_app.WOW_CODE if is_wow else wine_app.CODE, wow=is_wow)
        return code, normalize_gui(raw[end:],wine=True,wow=is_wow),check_identity(identity)
    if len(raw) >= LNX2.size and raw[:4] in (b'LNX2',b'LNX3'):
        _, n, identity = LNX2.unpack_from(raw)
        end = LNX2.size + n
        if n > (1048576 if raw[:4]==b'LNX3' else 65536) or end > len(raw):
            raise ValueError('app packet')
        code, state = raw[LNX2.size:end], raw[end:]
        validate(state,raw[:4]==b'LNX3')
        if raw[:4]==b'LNX3':state=normalize_gui(state)
        describe(code,1048576 if raw[:4]==b'LNX3' else 65536)
        return code, state, check_identity(identity)
    code, state = unpack(raw, b'LNX1', 65536)
    describe(code)
    return code, state, None


def load(vault, name):
    code, state, _ = load_profile(vault, name)
    return code, state


def plain_output(data):
    return ''.join(c if c in '\n\t' or not unicodedata.category(c).startswith('C')
                   else '\ufffd' for c in data.decode('utf-8', 'replace'))


class AppRun:
    def __init__(self, vault, name, stdin='', *, egress=None, target='', wide=False, wow=False):
        if egress is not None:raise ValueError('internet egress disabled')
        raw=vault.get_app(name)
        self.wine=raw[:4] in (b'WIN1',b'WIN2')
        self.stored_wow=raw[:4]==b'WIN2'
        self.wow=self.stored_wow or (self.wine and wow)
        self.gui=self.wine or raw[:4]==b'LNX3'
        code, state, identity = load_profile(vault, name, raw, wine_views=True)
        del raw
        if target and (not self.wine or target not in wine_app.targets(state, wow=self.wow)):
            raise ValueError('unknown installed program')
        if (wide or wow) and not self.wine:raise ValueError('wide or WoW64 mode requires Wine')
        if self.wine and stdin:raise ValueError('Wine takes no command line')
        data = target.encode('utf-8') if self.wine else stdin.encode()
        if self.wine:
            if wide:data=b':'+data
        if len(data)>4096:
            raise ValueError('app input')
        self.name = name
        self.upgraded = identity is None
        self.identity = identity if identity is not None else new_identity()
        self.token = vault.session
        self.version = vault.items[APP+name][0]
        packet = APP2.pack(b'APP3' if self.gui else b'APP2', self.identity, len(data)) + data
        if not self.wine:
            packet += state
        if self.gui:
            from gui_session import GuiSession
            self.session=GuiSession(code,packet,wine=True,wow=self.wow,wine_state=state) if self.wine else GuiSession(code,packet)
        else:
            self.session = Session(data=code, profile=packet, egress=egress)

    def finish(self, vault):
        report = self.session.finish()
        reply, self.session.app_reply = self.session.app_reply, None
        token, self.token = self.token, None
        if (not token or token is not vault.session or self.session.stopping
                or report['status'] != 'complete' or report['host']['disposal'] != 'confirmed'
                or vault.items[APP+self.name][0] != self.version):
            raise ValueError('session not verified or locked')
        output, state = unpack(reply, b'OUT1', 8192,self.gui,wine=self.wine,wow=self.wow)
        del reply
        if self.gui:state=normalize_gui(state,wine=self.wine,wow=self.wow)
        code, old, current_id = load_profile(vault, self.name, wine_views=True)
        expected = (wine_app.bundle_parts(code,old,wow=self.wow)[1] if self.wine
                    else describe(code,1048576 if self.gui else 65536))
        if report['input'] != expected or (current_id is not None and current_id != self.identity):
            raise ValueError('app mismatch')
        guest = report['guest']
        success = guest['exit_code'] == 0 and guest['signal'] is None
        if success and self.wine:
            # A short / missing prefix must not replace the last complete one.
            wine_app.check_prefix(state)
        save_wow = self.stored_wow or (
            self.wow and (len(state)>wine_app.STATE
                          or validate(state,True,wine=True,wow=True)>1024
                          or wine_app.has_pe32_target(state)))
        if success and (state != old or self.upgraded or save_wow != self.stored_wow):
            # Always reuse authenticated installed code and per-app virtual identity.
            magic = b'WIN2' if save_wow else b'WIN1' if self.wine else b'LNX3' if self.gui else b'LNX2'
            vault.put_app(self.name, LNX2.pack(magic, len(code), self.identity), self.version,
                          payloads=(code, state))
        res = dict(success=success, output=plain_output(output), exit_code=guest['exit_code'],
                   signal=guest['signal'], state_bytes=len(state if success else old),
                   peak=report['host']['worker_peak_bytes'], elapsed_ms=report['host']['elapsed_ms'],
                   wow=self.wow)
        return res
