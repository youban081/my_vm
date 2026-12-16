"""Offline x64 and WoW64 (32-bit/large) PE apps. No host Wine, shell, extraction or DLL loading."""
import hashlib
import struct

CODE = 2 * 1024**2
STATE = 5 * 1024**2
COMPANIONS = 3 * 1024**2  # Leave headroom for registry and application state.
OUTPUT = STATE + 8200
LIMIT = 200 * 1024**2

WOW_CODE = 32 * 1024**2
WOW_STATE = 64 * 1024**2
WOW_COMPANIONS = 48 * 1024**2
WOW_OUTPUT = WOW_STATE + 8200
WOW_LIMIT = 480 * 1024**2
WOW_MAX_FILES = 256
WOW_STATE_FILES = 4096


def executable(data, limit=None, *, wow=False):
    """Validate file geometry only. This is not a trust decision."""
    if limit is None:
        limit = WOW_CODE if wow else CODE
    if not 64 <= len(data) <= limit or data[:2] != b'MZ':
        raise ValueError('PE length or magic')
    p = int.from_bytes(data[60:64], 'little')
    if not 64 <= p <= len(data)-24:
        raise ValueError('PE offset')
    sig, arch, count, optional, flags = struct.unpack_from('<4sHH12xHH', data, p)
    p += 24
    is64 = arch == 0x8664 and 112 <= optional <= 4096 and data[p:p+2] == b'\x0b\x02'
    is32 = wow and arch == 0x014c and 96 <= optional <= 4096 and data[p:p+2] == b'\x0b\x01'
    if (sig != b'PE\0\0' or not (is64 or is32) or not 1 <= count <= 96 or flags & 0x2002 != 2
            or p+optional+40*count > len(data)
            or int.from_bytes(data[p+68:p+70],'little') not in (2,3)):
        raise ValueError('Windows GUI or console EXE required')
    for i in range(count):
        length, offset = struct.unpack_from('<II', data, p+optional+40*i+16)
        if length and (offset < p+optional+40*count or offset+length > len(data)):
            raise ValueError('PE section bounds')
    return {'kind':4 if is32 else 3,
            'type':'Windows x86 · WoW64' if is32 else 'Windows x64 · Wine',
            'bytes':len(data), 'sha256':hashlib.sha256(data).hexdigest()}


def bundle_parts(code, state, *, wow=False):
    info = executable(code, WOW_CODE if wow else CODE, wow=wow)
    if len(state)>(WOW_STATE if wow else STATE):
        raise ValueError('Wine storage limit')
    header = struct.pack('<4sI', b'WIN2' if wow else b'WIN1', len(code))
    digest = hashlib.sha256(header)
    digest.update(code)
    digest.update(state)
    parts = (header, code, state)
    return parts, dict(info, bytes=sum(map(len, parts)), sha256=digest.hexdigest())


def bundle(code, state, *, wow=False):
    parts, _ = bundle_parts(code, state, wow=wow)
    return b''.join(parts)


def descriptor(data, *, wow=False):
    magic = b'WIN2' if wow else b'WIN1'
    if data[:4]!=magic or len(data)<8:
        raise ValueError('Wine bundle')
    end=8+int.from_bytes(data[4:8],'little')
    if end>len(data) or len(data)-end>(WOW_STATE if wow else STATE):
        raise ValueError('Wine bundle size')
    info=executable(memoryview(data)[8:end], WOW_CODE if wow else CODE, wow=wow)
    return dict(info, bytes=len(data), sha256=hashlib.sha256(data).hexdigest())


def check_prefix(state):
    from apps import ENTRY
    required={b'drive_c/',b'system.reg',b'user.reg',b'userdef.reg'}
    pos=0
    while pos<len(state):
        n,size=ENTRY.unpack_from(state,pos)
        pos+=ENTRY.size
        name=bytes(state[pos:pos+n])
        pos+=n
        if name in required and (name==b'drive_c/' or bytes(state[pos:pos+min(32,size)]).startswith(b'WINE REGISTRY Version')):
            required.remove(name)
        pos+=size
    if required:raise ValueError('incomplete Wine prefix')


def targets(state, *, wow=False):
    """Only display actual saved PE executables. Never infer a command line."""
    from apps import validate, ENTRY
    validate(state, True, wine=True, wow=wow)
    pos=0
    choices=[]
    limit=WOW_STATE if wow else STATE
    while pos<len(state):
        n,size=ENTRY.unpack_from(state,pos)
        pos+=ENTRY.size
        name=bytes(state[pos:pos+n])
        pos+=n
        if name.startswith(b'drive_c/') and name.lower().endswith(b'.exe') and len(name)<=228:
            relative=name[8:].decode('utf-8')
            try:
                for part in relative.split('/'):
                    windows_name(part)
                executable(memoryview(state)[pos:pos+size], limit, wow=wow)
            except ValueError:
                pass
            else:
                choices.append(relative)
        pos+=size
    return sorted(choices,key=str.casefold)


def has_pe32_target(state):
    """Return True if any saved target executable in state is 32-bit PE32."""
    from apps import ENTRY
    pos=0
    while pos<len(state):
        n,size=ENTRY.unpack_from(state,pos)
        pos+=ENTRY.size
        name=bytes(state[pos:pos+n])
        pos+=n
        if name.startswith(b'drive_c/') and name.lower().endswith(b'.exe') and len(name)<=228:
            try:
                if executable(memoryview(state)[pos:pos+size], WOW_STATE, wow=True)['kind']==4:
                    return True
            except ValueError:
                pass
        pos+=size
    return False


def windows_name(name):
    """An unambiguous single Windows filename, never a device, stream or path."""
    import unicodedata
    stem=name.split('.',1)[0].rstrip(' ').upper()
    if (not name or len(name.encode())>220 or name[-1] in ' .'
            or any(c in '<>:"/\\|?*' or unicodedata.category(c).startswith('C') for c in name)
            or stem in {'CON','PRN','AUX','NUL','CONIN$','CONOUT$'}
            or (len(stem)==4 and stem[:3] in ('COM','LPT') and stem[3] in '0123456789¹²³')):
        raise ValueError('unsafe Windows filename')


def _read_import(f, before, state, name, main):
    """Read only the checked size, keeping one copy of companion contents."""
    import os
    from apps import ENTRY
    if main:
        data = f.read(before.st_size)
        if len(data) != before.st_size:
            raise ValueError('file changed')
    else:
        data = None
        state.extend(ENTRY.pack(len(name), before.st_size))
        state.extend(name)
        remaining = before.st_size
        while remaining:
            block = f.read(min(65536, remaining))
            if not block:
                raise ValueError('file changed')
            state.extend(block)
            remaining -= len(block)
    if f.read(1) or before.st_ctime_ns != os.fstat(f.fileno()).st_ctime_ns:
        raise ValueError('file changed')
    return data


def install_files(vault, paths, *, wow=False):
    """Only the explicitly selected files. No directory walk, unpacking or host loader."""
    from pathlib import Path
    import os
    import stat
    import unicodedata
    from apps import ENTRY, LNX2, new_identity, validate
    from analysis import ROOT
    max_files = WOW_MAX_FILES if wow else 64
    code_limit = WOW_CODE if wow else CODE
    comp_limit = WOW_COMPANIONS if wow else COMPANIONS
    if not 2<=len(paths)<=max_files or not all(paths):
        raise ValueError('select one EXE and companion files')
    paths=[Path(p) for p in paths]
    mains=[p for p in paths if p.suffix.lower()=='.exe']
    if len(mains)!=1 or len({p.parent for p in paths})!=1:
        raise ValueError('one directory and one EXE required')
    root=paths[0].parent.absolute()
    if (root.resolve()!=root or root.is_relative_to(vault.path.resolve())
            or root.is_relative_to((ROOT/'.state').resolve())):
        raise ValueError('internal or indirect source')
    state=bytearray(ENTRY.pack(8,0)+b'drive_c/')
    names={'windows','users','program files','program files (x86)','programdata','vm-input.exe'}
    directory=os.open(root,os.O_DIRECTORY|os.O_CLOEXEC|os.O_NOFOLLOW)
    try:
        for path in paths:
            windows_name(path.name)
            key=unicodedata.normalize('NFC',path.name).casefold()
            if key in names:raise ValueError('conflicting Windows filename')
            names.add(key)
            main=path==mains[0]
            name=b'drive_c/'+path.name.encode()
            remaining=code_limit if main else comp_limit-len(state)-len(name)-ENTRY.size
            flags=os.O_RDONLY|os.O_NONBLOCK|os.O_CLOEXEC|os.O_NOFOLLOW
            before=os.stat(path.name,dir_fd=directory,follow_symlinks=False)
            if not stat.S_ISREG(before.st_mode) or before.st_nlink!=1 or before.st_size>remaining:
                raise ValueError('portable file type or quota')
            with os.fdopen(os.open(path.name,flags,dir_fd=directory),'rb') as f:
                st=os.fstat(f.fileno())
                if not os.path.samestat(before,st) or not stat.S_ISREG(st.st_mode):
                    raise ValueError('file replaced')
                data = _read_import(f, before, state, name, main)
            if main:
                info=executable(data, code_limit, wow=wow)
                code=data
    finally:
        os.close(directory)
    # Keep small x64 portable bundles on the 168 MiB WIN1 profile automatically.
    use_wow = wow and (info['kind']==4 or len(code)>CODE or len(state)>COMPANIONS or len(paths)>64)
    validate(state,True,wine=True,wow=use_wow)
    magic=b'WIN2' if use_wow else b'WIN1'
    vault.put_app(mains[0].name,LNX2.pack(magic,len(code),new_identity()),payloads=(code,state))
    return info


def scan_folder_exes(folder_path):
    """Safely list top-level regular .exe files in a folder without following symlinks."""
    import os
    import stat
    from pathlib import Path
    root = Path(folder_path).absolute()
    if root.resolve() != root:
        raise ValueError('indirect folder path')
    dfd = os.open(root, os.O_DIRECTORY | os.O_CLOEXEC | os.O_NOFOLLOW)
    try:
        exes = []
        for entry in sorted(os.listdir(dfd), key=str.casefold):
            if not entry.lower().endswith('.exe'):
                continue
            st = os.stat(entry, dir_fd=dfd, follow_symlinks=False)
            if stat.S_ISREG(st.st_mode) and st.st_nlink == 1:
                windows_name(entry)
                exes.append(entry)
        return exes
    finally:
        os.close(dfd)


def install_folder(vault, folder_path, *, main_name=None, wow=True):
    """Bounded, symlink-free recursive import of a portable Windows app folder."""
    import os
    import stat
    import unicodedata
    from pathlib import Path
    from apps import ENTRY, LNX2, new_identity, normalize_gui, validate
    from analysis import ROOT

    max_entries = WOW_MAX_FILES if wow else 64
    max_depth = 8
    code_limit = WOW_CODE if wow else CODE
    comp_limit = WOW_COMPANIONS if wow else COMPANIONS
    root = Path(folder_path).absolute()
    if (root.resolve() != root or root.is_relative_to(vault.path.resolve())
            or root.is_relative_to((ROOT / '.state').resolve())):
        raise ValueError('internal or indirect folder')

    reserved_top = {'windows', 'users', 'program files', 'program files (x86)', 'programdata', 'vm-input.exe'}
    state = bytearray(ENTRY.pack(8, 0) + b'drive_c/')
    code = None
    info = None
    main_exe = None
    total_files = 0
    total_dirs = 0

    def walk(dfd, rel_prefix, depth):
        nonlocal code, info, main_exe, total_files, total_dirs
        if depth > max_depth:
            raise ValueError('folder nesting too deep')
        seen = set(reserved_top) if depth == 0 else set()
        entries = sorted(os.listdir(dfd))
        if depth == 0:
            top_exes = []
            for e in entries:
                st = os.stat(e, dir_fd=dfd, follow_symlinks=False)
                if stat.S_ISREG(st.st_mode) and e.lower().endswith('.exe'):
                    top_exes.append(e)
            if main_name is not None:
                if main_name not in top_exes:
                    raise ValueError('selected main EXE not found at folder root')
                main_exe = main_name
            elif len(top_exes) == 1:
                main_exe = top_exes[0]
            else:
                raise ValueError('folder must contain one top-level EXE or specify main_name')

        for entry in entries:
            windows_name(entry)
            key = unicodedata.normalize('NFC', entry).casefold()
            if key in seen:
                raise ValueError('conflicting or reserved Windows name')
            seen.add(key)
            rel = f'{rel_prefix}/{entry}' if rel_prefix else entry
            rel_bytes = rel.encode('utf-8')
            if len(rel_bytes) > 220:
                raise ValueError('Windows relative path too long')
            before = os.stat(entry, dir_fd=dfd, follow_symlinks=False)
            if stat.S_ISDIR(before.st_mode):
                if total_files + total_dirs + 1 >= max_entries:
                    raise ValueError('folder entry quota exceeded')
                dir_name = b'drive_c/' + rel_bytes + b'/'
                if len(state) + ENTRY.size + len(dir_name) > comp_limit:
                    raise ValueError('companion storage quota exceeded')
                state.extend(ENTRY.pack(len(dir_name), 0))
                state.extend(dir_name)
                total_dirs += 1
                sub_fd = os.open(entry, os.O_DIRECTORY | os.O_CLOEXEC | os.O_NOFOLLOW, dir_fd=dfd)
                try:
                    sub_st = os.fstat(sub_fd)
                    if not os.path.samestat(before, sub_st) or not stat.S_ISDIR(sub_st.st_mode):
                        raise ValueError('directory replaced during import')
                    walk(sub_fd, rel, depth + 1)
                finally:
                    os.close(sub_fd)
            elif stat.S_ISREG(before.st_mode):
                if before.st_nlink != 1:
                    raise ValueError('hardlinked file rejected')
                if total_files + total_dirs + 1 > max_entries:
                    raise ValueError('folder entry quota exceeded')
                is_main = (depth == 0 and entry == main_exe)
                full_name = b'drive_c/' + rel_bytes
                remaining = code_limit if is_main else comp_limit - len(state) - len(full_name) - ENTRY.size
                if before.st_size > remaining:
                    raise ValueError('folder file size quota exceeded')
                flags = os.O_RDONLY | os.O_NONBLOCK | os.O_CLOEXEC | os.O_NOFOLLOW
                with os.fdopen(os.open(entry, flags, dir_fd=dfd), 'rb') as f:
                    st = os.fstat(f.fileno())
                    if not os.path.samestat(before, st) or not stat.S_ISREG(st.st_mode):
                        raise ValueError('file replaced during import')
                    data = _read_import(f, before, state, full_name, is_main)
                total_files += 1
                if is_main:
                    info = executable(data, code_limit, wow=wow)
                    code = data
            else:
                raise ValueError('unsupported non-regular file in folder')

    root_fd = os.open(root, os.O_DIRECTORY | os.O_CLOEXEC | os.O_NOFOLLOW)
    try:
        walk(root_fd, '', 0)
    finally:
        os.close(root_fd)
    if code is None or info is None or main_exe is None:
        raise ValueError('missing main EXE')
    use_wow = wow and (
        info['kind'] == 4
        or len(code) > CODE
        or len(state) > COMPANIONS
        or (total_files + total_dirs) > 64
    )
    packed_state = normalize_gui(state, wine=True, wow=use_wow)
    validate(packed_state, True, wine=True, wow=use_wow)
    magic = b'WIN2' if use_wow else b'WIN1'
    vault.put_app(main_exe, LNX2.pack(magic, len(code), new_identity()), payloads=(code, packed_state))
    return dict(info, wow=use_wow, files=total_files, dirs=total_dirs, name=main_exe)
