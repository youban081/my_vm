"""Persistent private files. Keys live in an isolated seccomp-locked Rust custody process."""
import ctypes
import fcntl
import json
import os
from pathlib import Path
import secrets
import socket
import stat
import struct
import subprocess
import unicodedata
from packet_reader import PacketReader

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.argon2 import Argon2id

ROOT = Path(__file__).resolve().parents[1]
HOME = ROOT / '.state/private-v1'
MAGIC_V1 = b'VMFOLDER1'
MAGIC = b'VMFOLDER2'
CHUNK = 64 * 1024
MAX_SIZE = 256 * 1024 * 1024
MAX_ITEMS = 1024
INDEX = 'catalog'
APP = 'app/'  # Slash is forbidden in file names, including imported files.
APP_LIMIT = 32 + 96 * 1024**2
INDEX_LIMIT = 2 * 1024 * 1024


def _vmctl_path():
    for rel in ('target/release/vmctl', 'target/debug/vmctl'):
        p = ROOT / rel
        if p.is_file():
            return str(p)
    raise FileNotFoundError('vmctl binary not built')


def _wipe(buf):
    if buf:
        ctypes.memset((ctypes.c_char * len(buf)).from_buffer(buf), 0, len(buf))


def _encode_password(password):
    if not isinstance(password, str) or not 12 <= len(password) <= 256:
        raise ValueError('password length')
    pw = bytearray(password.encode('utf-8'))
    if len(pw) > 1024:
        _wipe(pw)
        raise ValueError('password length')
    return pw


def _derive_raw_key(password, salt):
    """Legacy VMFOLDER1-only KDF helper."""
    pw = _encode_password(password)
    try:
        raw = Argon2id(
            salt=salt, length=32, iterations=2, lanes=1, memory_cost=19456
        ).derive(bytes(pw))
        return bytearray(raw)
    finally:
        _wipe(pw)


def _recv_exact(sock, n):
    out = bytearray()
    while len(out) < n:
        chunk = sock.recv(n - len(out))
        if not chunk:
            raise ValueError('vault custody disconnected')
        out.extend(chunk)
    return bytes(out)


class CustodyClient:
    """Isolated Rust helper holding all vault KDF, master, and item keys in mlock/MADV_DONTDUMP memory."""

    def __init__(self, password, salt):
        if len(salt) != 16:
            raise ValueError('salt length')
        pw = _encode_password(password)
        self.sock, child = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.settimeout(5)
        self.proc = None
        try:
            self.proc = subprocess.Popen(
                [_vmctl_path(), '__secure-vault-v1'],
                stdin=child,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                env={'LANG': 'C.UTF-8'},
                close_fds=True,
                start_new_session=True,
            )
        except BaseException:
            _wipe(pw)
            self.sock.close()
            raise
        finally:
            child.close()
        self.pid = self.proc.pid
        try:
            frame = bytearray(19 + len(pw))
            frame[0] = ord('K')
            frame[1:17] = salt
            struct.pack_into('>H', frame, 17, len(pw))
            frame[19:] = pw
            self._call_secret(frame)
        except BaseException:
            self.close()
            raise
        finally:
            _wipe(pw)

    def _read_reply(self):
        rlen = struct.unpack('>I', _recv_exact(self.sock, 4))[0]
        if rlen == 0 or rlen > INDEX_LIMIT:
            raise ValueError('vault custody reply length')
        reply = _recv_exact(self.sock, rlen)
        status = reply[:1]
        if status == b'T':
            raise InvalidTag('vault authentication failed')
        if status != b'K':
            raise ValueError('vault custody refused request')
        return reply[1:]

    def _call(self, payload):
        if self.sock is None:
            raise PermissionError('locked')
        self.sock.sendall(struct.pack('>I', len(payload)) + payload)
        return self._read_reply()

    def _call_secret(self, frame_ba):
        try:
            if self.sock is None:
                raise PermissionError('locked')
            self.sock.sendall(struct.pack('>I', len(frame_ba)))
            self.sock.sendall(frame_ba)
            return self._read_reply()
        finally:
            _wipe(frame_ba)

    def new_key(self):
        ref = self._call(b'N')
        if len(ref) != 16:
            raise ValueError('vault ref length')
        return ref.hex()

    def encrypt_chunk(self, ref_hex, index, total_size, plain):
        hdr = struct.pack('>c16sQQ', b'E', bytes.fromhex(ref_hex), index, total_size)
        return self._call(hdr + plain)

    def decrypt_chunk(self, ref_hex, index, total_size, ct_and_tag):
        hdr = struct.pack('>c16sQQ', b'D', bytes.fromhex(ref_hex), index, total_size)
        return self._call(hdr + ct_and_tag)

    def remove_key(self, ref_hex):
        self._call(b'R' + bytes.fromhex(ref_hex))

    def verify_password(self, password, salt):
        if len(salt) != 16:
            raise ValueError('salt length')
        pw = _encode_password(password)
        try:
            frame = bytearray(19 + len(pw))
            frame[0] = ord('V')
            frame[1:17] = salt
            struct.pack_into('>H', frame, 17, len(pw))
            frame[19:] = pw
            self._call_secret(frame)
        finally:
            _wipe(pw)

    def _pack_catalog_entries(self, header, entries):
        parts = [header, struct.pack('>H', len(entries))]
        for name, record in entries.items():
            ref_hex, _, size = record
            nb = name.encode('utf-8')
            parts.append(struct.pack('>16sQH', bytes.fromhex(ref_hex), size, len(nb)))
            parts.append(nb)
        return b''.join(parts)

    def seal_catalog(self, header, entries):
        return self._call(b'S' + self._pack_catalog_entries(header, entries))

    def _build_rotation_frame(self, cmd, cur_salt, new_salt, cur_pw, new_pw, extra=b''):
        if len(cur_salt) != 16 or len(new_salt) != 16:
            raise ValueError('salt length')
        cpw = _encode_password(cur_pw)
        try:
            npw = _encode_password(new_pw)
            try:
                frame = bytearray(37 + len(cpw) + len(npw) + len(extra))
                frame[0] = ord(cmd)
                frame[1:17] = cur_salt
                frame[17:33] = new_salt
                struct.pack_into('>HH', frame, 33, len(cpw), len(npw))
                off = 37 + len(cpw)
                frame[37:off] = cpw
                frame[off:off + len(npw)] = npw
                if extra:
                    frame[off + len(npw):] = extra
                return frame
            finally:
                _wipe(npw)
        finally:
            _wipe(cpw)

    def seal_catalog_with_password(self, cur_pw, cur_salt, new_pw, new_salt, header, entries):
        packed = self._pack_catalog_entries(header, entries)
        frame = self._build_rotation_frame('Q', cur_salt, new_salt, cur_pw, new_pw, packed)
        return self._call_secret(frame)

    def commit_password(self, cur_pw, cur_salt, new_pw, new_salt):
        frame = self._build_rotation_frame('P', cur_salt, new_salt, cur_pw, new_pw)
        self._call_secret(frame)

    def open_catalog(self, header, body):
        raw = self._call(b'O' + header + body)
        if len(raw) < 2:
            raise ValueError('invalid catalog')
        count = struct.unpack_from('>H', raw, 0)[0]
        if count > MAX_ITEMS:
            raise ValueError('invalid catalog')
        pos = 2
        items = {}
        for _ in range(count):
            if len(raw) - pos < 26:
                raise ValueError('invalid catalog')
            ref_bytes, size, nlen = struct.unpack_from('>16sQH', raw, pos)
            pos += 26
            if nlen == 0 or len(raw) - pos < nlen:
                raise ValueError('invalid catalog')
            name = raw[pos:pos + nlen].decode('utf-8')
            pos += nlen
            items[name] = [ref_bytes.hex(), None, size]
        if pos != len(raw):
            raise ValueError('invalid catalog')
        return items

    def close(self):
        sock, self.sock = self.sock, None
        proc, self.proc = self.proc, None
        try:
            if sock is not None:
                try:
                    sock.sendall(struct.pack('>I', 1) + b'L')
                    _recv_exact(sock, 5)
                except (OSError, ValueError):
                    pass
                finally:
                    sock.close()
        finally:
            if proc is not None:
                try:
                    proc.wait(timeout=2)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait()


def check_name(name):
    if (not isinstance(name, str) or not name.strip() or name in ('.', '..')
            or '/' in name or '\\' in name or len(name.encode()) > 255
            or any(unicodedata.category(c).startswith('C') for c in name)):
        raise ValueError('invalid name')


def private_dir(path):
    path.mkdir(mode=0o700, exist_ok=True)
    meta = path.lstat()
    if not stat.S_ISDIR(meta.st_mode) or meta.st_uid != os.getuid() or meta.st_mode & 0o077:
        raise PermissionError('private directory required')


def unlock_key(password, salt):
    """Legacy VMFOLDER1 helper retained for read-compatibility of existing vaults."""
    raw = _derive_raw_key(password, salt)
    try:
        return AESGCM(bytes(raw))
    finally:
        _wipe(raw)


def open_input(path, limit, private=False):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    try:
        meta = os.fstat(fd)
        if not stat.S_ISREG(meta.st_mode) or meta.st_size > limit:
            raise ValueError('file type or size')
        if private and (meta.st_uid != os.getuid() or meta.st_nlink != 1 or meta.st_mode & 0o077):
            raise PermissionError('unsafe private file')
        return os.fdopen(fd, 'rb')
    except BaseException:
        os.close(fd)
        raise


def create_file(path):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
    return os.fdopen(fd, 'wb')


class Vault:
    def __init__(self, directory=HOME):
        self.path = Path(directory)
        self.lock_fd = None
        self.session = None
        self.key = None
        self.custody = None
        self.version = 2
        self.items = {}

    def lock(self):
        self.items.clear()
        self.session = None
        self.key = None
        custody, self.custody = self.custody, None
        lock_fd, self.lock_fd = self.lock_fd, None
        try:
            if custody is not None:
                custody.close()
        finally:
            if lock_fd is not None:
                os.close(lock_fd)

    def _require(self):
        if self.key is None or self.lock_fd is None or (self.version == 2 and self.custody is None):
            raise PermissionError('locked')

    def unlock(self, password, create=False):
        if self.lock_fd is not None:
            raise ValueError('already open')
        private_dir(self.path.parent)
        private_dir(self.path)
        self.lock_fd = os.open(self.path, os.O_DIRECTORY | os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
        try:
            dir_meta = os.fstat(self.lock_fd)
            if not stat.S_ISDIR(dir_meta.st_mode) or dir_meta.st_uid != os.getuid() or dir_meta.st_mode & 0o077:
                raise PermissionError('private directory required')
            self.session = object()
            fcntl.flock(self.lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            if create:
                if any(self.path.iterdir()):
                    raise FileExistsError('existing folder')
                self.salt = secrets.token_bytes(16)
                self.version = 2
                self.custody = CustodyClient(password, self.salt)
                self.key = True
                self._commit({})
                return
            with open_input(self.path / INDEX, INDEX_LIMIT, True) as src:
                raw = src.read(INDEX_LIMIT + 1)
            if raw.startswith(MAGIC):
                self.version = 2
                start = len(MAGIC) + 16
                if not start + 28 <= len(raw) <= INDEX_LIMIT:
                    raise ValueError('invalid catalog')
                self.salt = raw[len(MAGIC):start]
                self.custody = CustodyClient(password, self.salt)
                self.key = True
                items = self.custody.open_catalog(raw[:start], raw[start:])
                for name, record in items.items():
                    check_name(name.removeprefix(APP))
                    ref, _, size = record
                    if (len(ref) != 32 or bytes.fromhex(ref).hex() != ref
                            or type(size) is not int or not 0 <= size <= MAX_SIZE
                            or (name.startswith(APP) and size > APP_LIMIT)):
                        raise ValueError('invalid entry')
                    with open_input(self.path / ref, MAX_SIZE + 16 * (MAX_SIZE // CHUNK + 1), True) as obj:
                        if os.fstat(obj.fileno()).st_size != size + 16 * max(1, (size + CHUNK - 1) // CHUNK):
                            raise ValueError('truncated object')
                self.items = items
                return
            if raw.startswith(MAGIC_V1):
                self.version = 1
                start = len(MAGIC_V1) + 16
                if not start + 28 <= len(raw) <= INDEX_LIMIT:
                    raise ValueError('invalid catalog')
                self.salt = raw[len(MAGIC_V1):start]
                self.key = unlock_key(password, self.salt)
                clear = self.key.decrypt(raw[start:start + 12], raw[start + 12:], raw[:start])
                items = json.loads(clear)
                if not isinstance(items, dict) or len(items) > MAX_ITEMS:
                    raise ValueError('invalid catalog')
                for name, record in items.items():
                    check_name(name.removeprefix(APP))
                    ref, key, size = record
                    if (len(ref) != 32 or bytes.fromhex(ref).hex() != ref or len(bytes.fromhex(key)) != 32
                            or type(size) is not int or not 0 <= size <= MAX_SIZE
                            or (name.startswith(APP) and size > APP_LIMIT)):
                        raise ValueError('invalid entry')
                    with open_input(self.path / ref, MAX_SIZE + 16 * (MAX_SIZE // CHUNK + 1), True) as obj:
                        if os.fstat(obj.fileno()).st_size != size + 16 * max(1, (size + CHUNK - 1) // CHUNK):
                            raise ValueError('truncated object')
                self.items = items
                return
            raise ValueError('invalid catalog')
        except BaseException:
            self.lock()
            raise

    def _commit(self, entries):
        self._require()
        if self.version == 2:
            header = MAGIC + self.salt
            sealed = header + self.custody.seal_catalog(header, entries)
        else:
            nonce = secrets.token_bytes(12)
            header = MAGIC_V1 + self.salt
            data = json.dumps(entries, ensure_ascii=False, separators=(',', ':')).encode()
            sealed = header + nonce + self.key.encrypt(nonce, data, header)
        if len(sealed) > INDEX_LIMIT:
            raise ValueError('catalog quota')
        temp = self.path / ('.new-' + secrets.token_hex(16))
        with create_file(temp) as f:
            try:
                f.write(sealed)
                f.flush()
                os.fsync(f.fileno())
                os.replace(temp, self.path / INDEX)
                self.items = entries
                os.fsync(self.lock_fd)
            finally:
                temp.unlink(missing_ok=True)

    def _put(self, name, src, size, replace=False, *, app=False):
        self._require()
        check_name(name)
        if app:
            if size > APP_LIMIT:
                raise ValueError('app quota')
            name = APP + name
        old = self.items.get(name)
        if old and not replace:
            raise FileExistsError('already exists')
        if size > MAX_SIZE or (not old and len(self.items) >= MAX_ITEMS):
            raise ValueError('quota')
        if self.version == 2:
            ref = self.custody.new_key()
            target = self.path / ref
            with create_file(target) as dest:
                try:
                    for i in range(max(1, (size + CHUNK - 1) // CHUNK)):
                        n = min(CHUNK, size - i * CHUNK)
                        data = src.read(n)
                        if len(data) != n:
                            raise ValueError('source changed')
                        dest.write(self.custody.encrypt_chunk(ref, i, size, data))
                    if src.read(1):
                        raise ValueError('source changed')
                    dest.flush()
                    os.fsync(dest.fileno())
                    os.fsync(self.lock_fd)
                    self._commit({**self.items, name: [ref, None, size]})
                except BaseException:
                    if self.items.get(name, [None])[0] != ref:
                        target.unlink(missing_ok=True)
                        try:
                            self.custody.remove_key(ref)
                        except (OSError, ValueError):
                            pass
                    raise
            if old:
                (self.path / old[0]).unlink()
                os.fsync(self.lock_fd)
                self.custody.remove_key(old[0])
            return
        # Legacy VMFOLDER1 write path.
        key = secrets.token_bytes(32)
        cipher = AESGCM(key)
        ref = secrets.token_hex(16)
        aad = MAGIC_V1 + bytes.fromhex(ref) + size.to_bytes(8, 'big')
        target = self.path / ref
        with create_file(target) as dest:
            try:
                for i in range(max(1, (size + CHUNK - 1) // CHUNK)):
                    n = min(CHUNK, size - i * CHUNK)
                    data = src.read(n)
                    if len(data) != n:
                        raise ValueError('source changed')
                    dest.write(cipher.encrypt(i.to_bytes(12, 'big'), data, aad))
                if src.read(1):
                    raise ValueError('source changed')
                dest.flush()
                os.fsync(dest.fileno())
                os.fsync(self.lock_fd)
                self._commit({**self.items, name: [ref, key.hex(), size]})
            except BaseException:
                if self.items.get(name, [None])[0] != ref:
                    target.unlink(missing_ok=True)
                raise
        if old:
            (self.path / old[0]).unlink()
            os.fsync(self.lock_fd)

    def add(self, path):
        self._require()
        path = Path(path)
        if path.resolve().is_relative_to(self.path.resolve()):
            raise ValueError('private storage path')
        with open_input(path, MAX_SIZE) as src:
            self._put(path.name, src, os.fstat(src.fileno()).st_size)

    def save_note(self, name, text, replace=False):
        from io import BytesIO
        data = text.encode()
        if len(data) > CHUNK or not name.endswith('.txt'):
            raise ValueError('note size or type')
        self._put(name, BytesIO(data), len(data), replace)

    def put_app(self, name, package, previous=None, *, payloads=()):
        self._require()
        check_name(name)
        if previous is not None and self.items[APP + name][0] != previous:
            raise ValueError('stale app')
        source = PacketReader(package, *payloads)
        self._put(name, source, source.size, previous is not None, app=True)

    def get_app(self, name):
        from io import BytesIO
        self._require()
        check_name(name)
        size = self.items[APP + name][2]
        if not 0 <= size <= APP_LIMIT:
            raise ValueError('app quota')
        with BytesIO() as out:
            for chunk in self._chunks(APP + name):
                out.write(chunk)
            if out.tell() != size:
                raise ValueError('app length')
            return out.getvalue()

    def get_app_header(self, name, n=32):
        """Read only the first chunk of an app package to inspect its 4-byte magic quickly."""
        self._require()
        check_name(name)
        for chunk in self._chunks(APP + name):
            return chunk[:n]
        return b''

    def _chunks(self, name):
        self._require()
        ref, key, size = self.items[name]
        if self.version == 2:
            with open_input(self.path / ref, MAX_SIZE + 16 * (MAX_SIZE // CHUNK + 1), True) as src:
                for i in range(max(1, (size + CHUNK - 1) // CHUNK)):
                    n = min(CHUNK, size - i * CHUNK) + 16
                    chunk = src.read(n)
                    if len(chunk) != n:
                        raise ValueError('truncated object')
                    yield self.custody.decrypt_chunk(ref, i, size, chunk)
                if src.read(1):
                    raise ValueError('extra bytes')
            return
        aad = MAGIC_V1 + bytes.fromhex(ref) + size.to_bytes(8, 'big')
        cipher = AESGCM(bytes.fromhex(key))
        with open_input(self.path / ref, MAX_SIZE + 16 * (MAX_SIZE // CHUNK + 1), True) as src:
            for i in range(max(1, (size + CHUNK - 1) // CHUNK)):
                n = min(CHUNK, size - i * CHUNK) + 16
                chunk = src.read(n)
                if len(chunk) != n:
                    raise ValueError('truncated object')
                yield cipher.decrypt(i.to_bytes(12, 'big'), chunk, aad)
            if src.read(1):
                raise ValueError('extra bytes')

    def read_small(self, name, *, limit=CHUNK):
        self._require()
        check_name(name)
        if not 0 < limit <= 32 * 1024**2 or self.items[name][2] > limit:
            raise ValueError('size')
        return b''.join(self._chunks(name))

    def export(self, name, path):
        self._require()
        check_name(name)
        target = Path(path)
        if target.resolve().is_relative_to(self.path.resolve()):
            raise ValueError('private storage path')
        with create_file(target) as dest:
            try:
                for data in self._chunks(name):
                    dest.write(data)
                dest.flush()
                os.fsync(dest.fileno())
            except BaseException:
                target.unlink(missing_ok=True)
                raise

    def remove(self, name):
        self._require()
        entries = self.items.copy()
        ref = entries.pop(name)[0]
        self._commit(entries)
        (self.path / ref).unlink()
        os.fsync(self.lock_fd)
        if self.version == 2:
            self.custody.remove_key(ref)

    def change_password(self, old_password, new_password):
        """Atomically rotate the vault master key inside Rust custody without exposing keys or KDF output."""
        self._require()
        if self.version != 2:
            raise ValueError('password rotation requires VMFOLDER2')
        if old_password == new_password:
            raise ValueError('new password must differ from current password')
        _encode_password(new_password)
        # Verify old password in constant time inside Rust custody before deriving new key.
        self.custody.verify_password(old_password, self.salt)
        new_salt = secrets.token_bytes(16)
        new_header = MAGIC + new_salt
        sealed = new_header + self.custody.seal_catalog_with_password(
            old_password, self.salt, new_password, new_salt, new_header, self.items
        )
        if len(sealed) > INDEX_LIMIT:
            raise ValueError('catalog quota')
        temp = self.path / ('.new-' + secrets.token_hex(16))
        replaced = False
        try:
            with create_file(temp) as f:
                try:
                    f.write(sealed)
                    f.flush()
                    os.fsync(f.fileno())
                    os.replace(temp, self.path / INDEX)
                    replaced = True
                    os.fsync(self.lock_fd)
                finally:
                    temp.unlink(missing_ok=True)
            # Only swap active master key in custody after atomic disk commit succeeds.
            self.custody.commit_password(old_password, self.salt, new_password, new_salt)
        except BaseException:
            # If the on-disk catalog already switched to new_key/new_salt, fail closed
            # rather than leaving the vault open with stale in-memory salt/key state.
            if replaced:
                self.lock()
            raise
        self.salt = new_salt

    def security_status(self):
        """Return live key-custody attestation and vault storage metrics."""
        self._require()
        apps_n = sum(1 for k in self.items if k.startswith(APP))
        files_n = len(self.items) - apps_n
        total_bytes = sum(r[2] for r in self.items.values())
        info = {
            'format': 'VMFOLDER2' if self.version == 2 else 'VMFOLDER1',
            'item_count': len(self.items),
            'file_count': files_n,
            'app_count': apps_n,
            'total_bytes': total_bytes,
            'python_holds_zero_item_keys': all(r[1] is None for r in self.items.values()),
            'custody_pid': None,
            'seccomp': None,
            'no_new_privs': None,
            'vm_lock_kib': 0,
        }
        if self.custody is not None and self.custody.pid:
            info['custody_pid'] = self.custody.pid
            try:
                st = Path(f'/proc/{self.custody.pid}/status').read_text()
                for line in st.splitlines():
                    if line.startswith('Seccomp:'):
                        info['seccomp'] = int(line.split()[1])
                    elif line.startswith('NoNewPrivs:'):
                        info['no_new_privs'] = int(line.split()[1])
                    elif line.startswith('VmLck:'):
                        info['vm_lock_kib'] = int(line.split()[1])
            except OSError:
                pass
        return info
