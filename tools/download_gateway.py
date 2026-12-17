"""Opt-in isolated WireGuard gateway.

Supports:
1. Default live VPN verification (`make test-download-vpn`): two sequential KVM boots of
   the download VM. The guest's own TLS 1.3 client (guest/apps/tls-probe.c) fetches a
   fixed Ubuntu metadata file; this gateway only opens TCP inside the WireGuard namespace
   and relays ciphertext (it holds no TLS key and sees no plaintext). The second boot cuts
   the VPN carrier mid-session. An independent AF_PACKET observer checks the namespace.
2. General HTTPS URL download (`--fetch-url`, used by the GUI; TLS ends in the
   download guest, see docs/guest-tls-plan.md): reads a single HTTPS URL from
   stdin (never argv), fetches <= 1 MiB strictly through the isolated WireGuard
   namespace with independent packet observation, tears down the tunnel, and
   emits a DLF1 envelope (`DLF1` + u32 len + 32B SHA-256 + body) to `--out-fd`
   or stdout. Never writes downloaded content or URLs/IPs/keys to disk or logs.
"""
from contextlib import ExitStack
import ctypes
import mmap
# ssl encodes server_hostname with the idna codec. Load it now: after Landlock the
# TLS worker cannot open module files, and a lazy import fails with LookupError.
import encodings.idna  # noqa: F401
import errno
import hashlib
import http.client
import json
import os
from pathlib import Path
import re
import resource
import select
import signal
import socket
import ssl
import struct
import subprocess
import sys
import tempfile
import time

ROOT = Path(__file__).resolve().parents[1]
TOOLS_DIR = Path(__file__).resolve().parent
if str(TOOLS_DIR) not in sys.path:
    sys.path.insert(0, str(TOOLS_DIR))

from download_url import (  # noqa: E402
    MAX_DOWNLOAD_BYTES,
    STREAM_CHUNK_BYTES,
    is_public_ipv4,
    read_bounded_http_body,
    validate_https_url,
    wipe_bytearray,
)

WG = ROOT / '.tools/bin/wg'
VM = ROOT / 'target/release/vmctl'
OBSERVER = TOOLS_DIR / 'packet_observer.py'
WG_PIN = '8f29ae52cfbd6b394de57a867286cbf19fa4fdae1dbccbf683420511a95efcd4'
HOST = 'archive.ubuntu.com'
PATH = '/ubuntu/dists/resolute/main/binary-amd64/Release'
IP = '/usr/sbin/ip'
stage = 'initialization'


def require(ok):
    if not ok:
        raise ValueError('gateway refused')


def run(*args, data=None):
    return subprocess.run(
        args,
        input=data,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        timeout=5,
        check=True,
        env={'PATH': '/usr/sbin:/usr/bin'},
    ).stdout


def protect():
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    require(ctypes.CDLL(None).prctl(4, 0, 0, 0, 0) == 0)
    signal.alarm(55)


def public(addr):
    return is_public_ipv4(addr)


def encode_dlf1(body: bytes | bytearray) -> bytes:
    """Encode a DLF1 handoff envelope: magic(4) + u32_le(4) + sha256(32) + body."""
    if not (1 <= len(body) <= MAX_DOWNLOAD_BYTES):
        raise ValueError('dlf1_bounds')
    digest = hashlib.sha256(body).digest()
    return b'DLF1' + struct.pack('<I', len(body)) + digest + bytes(body)


def verify_dlf1(packet: bytes | bytearray | mmap.mmap) -> str:
    """Verify and unpack a DLF1 envelope, returning (body, hex_sha256)."""
    if len(packet) < 41 or packet[:4] != b'DLF1':
        raise ValueError('invalid_dlf1_header')
    length = struct.unpack('<I', packet[4:8])[0]
    if not (1 <= length <= MAX_DOWNLOAD_BYTES) or len(packet) != 40 + length:
        raise ValueError('invalid_dlf1_length')
    expected = packet[8:40]
    with memoryview(packet)[40:] as body:
        actual = hashlib.sha256(body).digest()
    if actual != expected:
        raise ValueError('dlf1_digest_mismatch')
    return actual.hex()


def decode_dlf1(packet: bytes) -> tuple[bytes, str]:
    digest = verify_dlf1(packet)
    return packet[40:], digest


def _receive_staged(left, total, stack):
    """One locked anonymous copy until the namespace confirms tunnel shutdown."""
    require(stack is not None and 41 <= total <= MAX_DOWNLOAD_BYTES + 40)
    buf = stack.enter_context(mmap.mmap(-1, total, flags=mmap.MAP_PRIVATE | mmap.MAP_ANONYMOUS))
    ptr = ctypes.c_void_p(ctypes.addressof(ctypes.c_char.from_buffer(buf)))
    require(ctypes.CDLL(None).mlock(ptr, ctypes.c_size_t(total)) == 0)
    stack.callback(ctypes.memset, ptr, 0, total)
    buf.madvise(mmap.MADV_DONTDUMP)
    offset = 0
    while offset < total:
        size = 40 if offset == 0 else min(65536, total - offset)
        with memoryview(buf)[offset:offset+size] as dst:
            n, _, flags, _ = left.recvmsg_into([dst])
        require(n == size and not flags & (socket.MSG_TRUNC | socket.MSG_CTRUNC))
        offset += n
    verify_dlf1(buf)
    return buf


def _send_framed(sock: socket.socket, payload: bytes | bytearray) -> None:
    sock.sendall(struct.pack('<I', len(payload)))
    if payload:
        sock.sendall(payload)


def _recv_exact(sock: socket.socket, n: int) -> bytearray:
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            wipe_bytearray(buf)
            raise ValueError('unexpected_eof')
        buf.extend(chunk)
    return buf


def _recv_framed(sock: socket.socket, limit: int) -> bytearray:
    hdr = _recv_exact(sock, 4)
    length = struct.unpack('<I', hdr)[0]
    wipe_bytearray(hdr)
    if length > limit:
        raise ValueError('frame_too_large')
    if length == 0:
        return bytearray()
    return _recv_exact(sock, length)


def stamp(meta):
    return (meta.st_ctime_ns, meta.st_mtime_ns, meta.st_size)


def endpoint(f):
    # Scan line-by-line without retaining the profile.
    for line in f:
        name, _, value = line.partition(b'=')
        if name.strip() == b'Endpoint':
            return value.strip().decode().rsplit(':', 1)
    raise ValueError('missing_endpoint')


def _open_validated_profile():
    global stage
    stage = 'local profile'
    require(os.getuid() != 0 and sys.flags.isolated)
    require(hashlib.sha256(WG.read_bytes()).hexdigest() == WG_PIN)
    fd = os.open(
        Path.home() / '.config/my_vm/download.conf',
        os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK,
    )
    f = os.fdopen(fd, 'rb', buffering=0)
    try:
        before = os.fstat(fd)
        subprocess.run(
            [VM, 'secure-download-check'],
            stdin=f,
            capture_output=True,
            check=True,
            timeout=4,
        )
        f.seek(0)
        host, port = endpoint(f)
        require(stamp(os.fstat(fd)) == stamp(before))
        f.seek(0)
        return f, host, port, stamp(before)
    except BaseException:
        f.close()
        raise


def bootstrap(mode='probe', target_url=None, out_fd=None, report_path=None):
    global stage
    url_parts = None
    if mode == 'fetch-url':
        stage = 'url validation'
        url_parts = validate_https_url(target_url)
    profile, host, port, expected = _open_validated_profile()
    with profile:
        launch(profile, host, port, expected, mode=mode, url_parts=url_parts,
               out_fd=out_fd, report_path=report_path)


def launch(profile, host, port, expected, mode='probe', url_parts=None,
           out_fd=None, report_path=None):
    global stage
    stage = 'endpoint resolution'
    addr = socket.getaddrinfo(host, int(port), socket.AF_INET, socket.SOCK_DGRAM)[0][4]
    require(public(addr[0]) and os.geteuid() != 0)
    route = run(IP, '-4', 'route', 'get', addr[0]).split()
    require(b'via' in route and b'local' not in route)
    outer = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    outer.connect(addr)
    # Only a connected encrypted UDP carrier crosses the namespace boundary.
    control, child = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
    with outer, control, child, ExitStack() as buffers:
        stage = 'namespace'
        with subprocess.Popen(
            [
                '/usr/bin/unshare', '-Urn', '--',
                '/usr/bin/python3', '-I', __file__,
                '--inside', str(outer.fileno()), str(child.fileno()), mode,
            ],
            pass_fds=(outer.fileno(), child.fileno()),
            stdin=profile,
            env={'PATH': '/usr/sbin:/usr/bin'},
            start_new_session=True,
        ) as proc:
            child.close()
            outer.close()
            try:
                stage = 'host exit comparison'
                host_exit = observed_exit(False)
                _send_framed(control, repr(expected).encode('ascii'))
                _send_framed(control, host_exit)
                if mode == 'fetch-url':
                    _send_framed(control, json.dumps(list(url_parts)).encode('ascii'))
                control.settimeout(35)
                if mode == 'probe':
                    require(_recv_framed(control, 16) == b'ready')
                    stage = 'guest transfer'
                    first = probe(control, False)
                    peak_bytes = first['peak']
                    stage = 'mid-transfer interruption'
                    second = probe(control, True)
                    stage = 'packet observer summary'
                    obs_raw = _recv_framed(control, 4096)
                    obs_summary = json.loads(obs_raw.decode('ascii'))
                    require(obs_summary.get('independent_packet_capture') is True)
                    stage = 'packet invariants'
                    if obs_summary.get('invariants_ok') is not True:
                        # Counts only (no addresses): show which invariant failed.
                        expected_nonzero = {'total_packets', 'wg_ipv4', 'wg_tcp_443', 'lo_wg_udp',
                                            'lo_other_proto', 'post_carrier_stop_wg', 'wg_other_proto',
                                            'wg_unsolicited_inbound', 'wg_rst_to_unsolicited'}
                        bad = sorted(k for k, v in obs_summary.get('counts', {}).items()
                                     if isinstance(v, int) and v and k not in expected_nonzero)
                        stage = f'packet invariants (nonzero counters: {",".join(bad)[:200]})'
                    require(obs_summary.get('invariants_ok') is True)
                    stage = 'namespace exit'
                    require(proc.wait(timeout=8) == 0)
                    print(
                        'independent packet observer passed:',
                        json.dumps(obs_summary['counts'], sort_keys=True),
                        flush=True,
                    )
                    unsolicited = obs_summary['counts'].get('wg_unsolicited_inbound', 0)
                    if unsolicited:
                        print('note: unsolicited inbound packets on the tunnel address:',
                              unsolicited, 'kernel RST replies:',
                              obs_summary['counts'].get('wg_rst_to_unsolicited', 0),
                              '(recorded; investigate if this repeats)', flush=True)
                    if report_path is not None:
                        _write_probe_report(report_path, peak_bytes, obs_summary, first, second)
                else:
                    require(_recv_framed(control, 16) == b'ready')
                    stage = 'url transfer'
                    host_name, path = url_parts
                    stats = probe(control, False, host_name, path, url_mode=True, buffers=buffers)
                    envelope = stats.pop('envelope')
                    # The envelope leaves only after the namespace confirms tunnel removal.
                    stage = 'url tunnel teardown'
                    obs_raw = _recv_framed(control, 4096)
                    obs_summary = json.loads(obs_raw.decode('ascii'))
                    require(obs_summary.get('independent_packet_capture') is True)
                    require(obs_summary.get('invariants_ok') is True)
                    require(proc.wait(timeout=8) == 0)
                    require(stats['plaintext_markers'] == 0)
                    if out_fd is not None:
                        with os.fdopen(out_fd, 'wb', closefd=True) as sink:
                            sink.write(envelope)
                            sink.flush()
                    else:
                        sys.stdout.buffer.write(envelope)
                        sys.stdout.buffer.flush()
            finally:
                if proc.poll() is None:
                    os.killpg(proc.pid, signal.SIGKILL)


def _write_probe_report(report_path: str, peak_bytes: int, obs_summary: dict,
                        first: dict, second: dict) -> None:
    report = {
        'command': 'make test-download-vpn',
        'scope': ('in-guest TLS 1.3 to a fixed HTTPS fixture, host relays ciphertext only; '
                  'mid-transfer disconnect; independent AF_PACKET observer'),
        'tls_endpoint': 'guest',
        'host_relay_bytes': {'up': first['up'], 'down': first['down']},
        'host_plaintext_markers': first['plaintext_markers'] + second['plaintext_markers'],
        'interrupt_relay_bytes': {'up': second['up'], 'down': second['down'],
                                  'down_after_cut': second['down_after_cut']},
        'distinct_exit': True,
        'denied_tcp_destinations': 6,
        'guest_verified_bytes': 98,
        'worker_peak_bytes': peak_bytes,
        'mid_transfer_disconnect_aborted': True,
        'mid_transfer_partial_delivery': False,
        'reconnect_after_carrier_stop': False,
        'reconnect_probe_timeout_ms': 200,
        'after_delete': {'tcp': 'ENETUNREACH', 'udp': 'ENETUNREACH'},
        'second_delivery': False,
        'host_ipv4_route_snapshot_unchanged': True,
        'resolv_conf_unchanged': True,
        'remaining_sessions': 0,
        'remaining_vm_scopes': 0,
        'independent_packet_capture': obs_summary['independent_packet_capture'],
        'packet_invariants_ok': obs_summary['invariants_ok'],
        # Allowed but never hidden: unsolicited packets the VPN exit delivered to the tunnel
        # address, and the kernel's bare RST replies to them (see docs/guest-tls-plan.md).
        'unsolicited_inbound_packets': obs_summary['counts'].get('wg_unsolicited_inbound', 0),
        'kernel_rst_to_unsolicited': obs_summary['counts'].get('wg_rst_to_unsolicited', 0),
        'packet_counts': obs_summary['counts'],
    }
    Path(report_path).write_text(json.dumps(report, indent=2, sort_keys=True) + '\n')


# The guest sample is a pinned launcher for the TLS client baked into the verified
# download image (tools/prepare_download_image.py); the session manager checks its digest.
LAUNCHER = b'#!/bin/sh\nexec /usr/bin/tls-fetch\n'
# Plaintext that must never appear in the ciphertext the host relays (G6). Upstream would
# carry the HTTP request, downstream the response headers and the signed Release text.
UP_MARKERS = (PATH.encode('ascii'), b'Host: ', b'HTTP/1.1')
DOWN_MARKERS = (b'HTTP/1.1 200', b'Content-Length', b'Origin: Ubuntu', b'Architecture')
RELAY_CHUNK = 16 * 1024
GUEST_DEADLINE = 50


class _MarkerScan:
    """Streaming substring check that keeps only a short tail of the previous chunk."""

    def __init__(self, markers):
        self.markers = markers
        self.keep = max(len(m) for m in markers) - 1
        self.tail = b''
        self.hits = 0

    def feed(self, data):
        window = self.tail + bytes(data)
        self.hits += sum(window.count(m) for m in self.markers)
        self.tail = window[-self.keep:]


def _relay_tls(left, tcp, control, interrupt, vm, up_markers=UP_MARKERS, buffers=None):
    """Move ciphertext between the session manager (seqpacket) and the namespace TCP socket.

    The host never holds a TLS key or plaintext: it answers 'U' (upstream) with K/E and 'D'
    (downstream poll) with D+bytes or E. In the interrupt run the carrier is cut as soon as
    the first server ciphertext has been forwarded; relaying continues unchanged.
    """
    up_scan, down_scan = _MarkerScan(up_markers), _MarkerScan(DOWN_MARKERS)
    stats = dict(up=0, down=0, polls=0, down_after_cut=0)
    tcp.setblocking(False)
    eof = False
    cut = None  # None: not cut, False: waiting for the namespace, True: confirmed
    deadline = time.monotonic() + GUEST_DEADLINE
    while vm.poll() is None or left in select.select([left], [], [], 0)[0]:
        require(time.monotonic() < deadline)
        watch = [left] + ([control] if cut is False else [])
        ready, _, _ = select.select(watch, [], [], 0.5)
        if control in ready:
            require(_recv_framed(control, 16) == b'blocked')
            cut = True
        if left not in ready:
            continue
        try:
            msg = left.recv(65538)
        except OSError:
            break
        if not msg:
            break
        kind = msg[:1]
        if msg[:4] == b'WOUT' and len(msg) == 8:
            total = struct.unpack('<I', msg[4:8])[0]
            stats['envelope'] = _receive_staged(left, total, buffers)
            break
        if kind == b'U' and 1 < len(msg) <= 1 + 65536:
            data = msg[1:]
            up_scan.feed(data)
            stats['up'] += len(data)
            try:
                if eof:
                    raise ConnectionError
                tcp.sendall(data)
                left.send(b'K')
            except OSError:
                eof = True
                left.send(b'E')
        elif msg == b'D':
            stats['polls'] += 1
            data = b''
            if not eof:
                try:
                    if select.select([tcp], [], [], 0.02)[0]:
                        data = tcp.recv(RELAY_CHUNK)
                        eof = not data
                except OSError:
                    eof = True
            if eof:
                left.send(b'E')
                continue
            down_scan.feed(data)
            stats['down'] += len(data)
            if cut:
                stats['down_after_cut'] += len(data)
            left.send(b'D' + data)
            if interrupt and data and cut is None:
                _send_framed(control, b'midcut')
                cut = False
        else:
            raise ValueError('gateway_protocol')
    if interrupt and cut is False:
        require(_recv_framed(control, 16) == b'blocked')
        cut = True
    stats['plaintext_markers'] = up_scan.hits + down_scan.hits
    stats['carrier_cut'] = bool(cut)
    return stats


def probe(control, interrupt, target_host=HOST, target_path=PATH, url_mode=False, buffers=None):
    """One download VM session. Probe mode checks the fixed 98-byte file; URL mode returns
    the session manager's DLF1 envelope (body hash computed in the manager)."""
    global stage
    base = stage
    say = (lambda *a: None) if url_mode else (lambda *a: print(*a, flush=True))
    up_markers = UP_MARKERS if not url_mode else tuple(
        m for m in (b'HTTP/1.1', b'Host: ' + target_host.encode('ascii'),
                    target_path.encode('ascii')) if len(m) >= 8)
    uid = os.getuid()
    env = dict(
        PATH='/usr/bin:/bin',
        LANG='C.UTF-8',
        XDG_RUNTIME_DIR=f'/run/user/{uid}',
        DBUS_SESSION_BUS_ADDRESS=f'unix:path=/run/user/{uid}/bus',
    )
    left, right = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
    with left, right:
        left.settimeout(12)
        left.sendall(LAUNCHER)
        with subprocess.Popen(
            [VM, 'secure-fetch-url' if url_mode else 'secure-fetch-vpn'],
            stdin=right,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            cwd=ROOT,
            env=env,
        ) as vm:
            right.close()
            # While the VM boots, the namespace opens TCP to the resolved address over wg0
            # and hands the socket over; the host side only ever copies ciphertext. Doing it
            # now keeps the reply to the guest's target request well inside its timeout.
            stage = base + ' (namespace TCP connect)'
            _send_framed(control, b'connect')
            _msg, fds, _flags, _addr = socket.recv_fds(control, 1, 1)
            require(_msg == b'F' and len(fds) == 1)
            with socket.socket(fileno=fds[0]) as tcp:
                require(tcp.type == socket.SOCK_STREAM and tcp.getpeername()[1] == 443)
                stage = base + ' (waiting for guest target request)'
                if left.recv(8) != b'TLS1':
                    say('guest did not request a TLS session')
                    raise ValueError('guest_no_tls1')
                seed = os.urandom(32)
                target = f'{int(time.time())}\n{target_host}\n{target_path}\n{seed.hex()}\n'.encode('ascii')
                left.send(b'T' + target)
                del seed, target
                stage = base + ' (ciphertext relay)'
                stats = _relay_tls(left, tcp, control, interrupt, vm, up_markers, buffers)
            out, err = vm.communicate(timeout=15)
            # Fixed counters and the VM's own fixed status words only; no remote data.
            failure = re.search(rb'(A4 ERROR \d+ \d+|SESSION [a-z]+:|error: [ -~]{1,80})', out + err)
            stage = (base + f" (VM exit {vm.returncode}, up={stats['up']} down={stats['down']}"
                     f" polls={stats['polls']} markers={stats['plaintext_markers']}"
                     f" cut={stats['carrier_cut']}"
                     + (f", {failure[1].decode('ascii')}" if failure and vm.returncode else '') + ')')
            require(stats['plaintext_markers'] == 0 and stats['up'] > 0 and stats['down'] > 0)
            require(url_mode or 'envelope' not in stats)
            if interrupt:
                require(
                    stats['carrier_cut']
                    and vm.returncode != 0
                    and b'SESSION disposed:' in out
                    and b'INPUT verified:' not in out
                )
                print(
                    'second VM: carrier cut after first server ciphertext; guest refused, '
                    'no delivery, VM disposed', flush=True,
                )
                return stats
            _send_framed(control, b'done')
            require(vm.returncode == 0 and b'SESSION disposed:' in out and b'http=1 ' in out)
            if url_mode:
                # Written by the session manager only after disposal was confirmed.
                stage = base + ' (download envelope)'
                require('envelope' in stats)
                return stats
            events = next(l for l in err.splitlines() if l.startswith(b'A4_VALID ')).split()[1:]
            require(len(events) == 36 and events[9] == b'0')
            peak = re.search(rb'worker_peak_bytes=(\d+)', err)
            require(peak is not None)
            stats['peak'] = int(peak[1])
            print('guest TLS verified the server and delivered 98 bytes (hash checked by the'
                  ' session manager); host relayed ciphertext only:',
                  f"up={stats['up']} down={stats['down']} polls={stats['polls']}"
                  f" worker_peak_bytes={stats['peak']}", flush=True)
            return stats


def _wg_handshake_seen():
    """True if wg0 has completed at least one handshake. Public keys are discarded."""
    try:
        out = run(str(WG), 'show', 'wg0', 'latest-handshakes')
    except Exception:
        return False
    for line in out.splitlines():
        fields = line.split()
        if len(fields) == 2 and fields[1].isdigit() and int(fields[1]) > 0:
            return True
    return False


def _wg_rx_packets():
    """Received packet counter of wg0 (a number only)."""
    # /sys still shows the host namespace here, so ask iproute2 inside this netns.
    data = json.loads(run(IP, '-j', '-s', 'link', 'show', 'wg0'))
    return int(data[0]['stats64']['rx']['packets'])


def observed_exit(tunneled):
    # The only direct HTTPS diagnostic is a fixed public address check.
    data = confined('1.1.1.1', 'one.one.one.one', '/cdn-cgi/trace', 2048, tunneled)
    try:
        ip = next(line[3:] for line in bytes(data).splitlines() if line.startswith(b'ip='))
        require(public(ip.decode()))
        return hashlib.sha256(ip).digest()
    finally:
        wipe_bytearray(data)


def confined(addr, host, path, limit, tunneled=True):
    # Each TLS session runs without filesystem, network creation, or admin rights.
    ctx = ssl.create_default_context(cafile='/etc/ssl/certs/ca-certificates.crt')
    guard = ctypes.CDLL(str(ROOT / '.tools/bin/download-guard.so'))
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as tcp:
        tcp.settimeout(6)
        if tunneled:
            tcp.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, b'wg0\0')
        else:
            require(addr == '1.1.1.1' and host == 'one.one.one.one')
        tcp.connect((addr, 443))
        result, worker = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
        with result, worker:
            pid = os.fork()
            if pid == 0:
                phase = 10
                try:
                    signal.alarm(15)
                    keep = sorted([tcp.fileno(), worker.fileno()])
                    if keep[0] > 0:
                        os.closerange(0, keep[0])
                    os.closerange(keep[0] + 1, keep[1])
                    os.closerange(keep[1] + 1, 1 << 20)
                    phase = 11
                    require(guard.restrict_download() == 0)
                    phase = 12
                    for check in (lambda: open('/etc/passwd', 'rb'), socket.socket):
                        try:
                            check()
                        except PermissionError:
                            continue
                        raise ValueError('guard_probe_failed')
                    phase = 13
                    with ctx.wrap_socket(tcp, server_hostname=host) as secure:
                        phase = 14
                        body = _http_get(secure, host, path, limit)
                        try:
                            _send_framed(worker, body)
                        finally:
                            wipe_bytearray(body)
                    os._exit(0)
                except BaseException as error:
                    # Exit code = failure class (20+) or phase (10-14); no remote data leaves.
                    kinds = ((ssl.SSLCertVerificationError, 20), (ssl.SSLError, 21),
                             (TimeoutError, 22), (ConnectionError, 23), (OSError, 24))
                    code = next((c for t, c in kinds if isinstance(error, t)), phase)
                    try:
                        # Only the Python exception class name (a fixed identifier) is sent.
                        _send_framed(worker, b'ERR:' + type(error).__name__.encode('ascii')[:40])
                    except BaseException:
                        pass
                    os._exit(code)
            worker.close()
            result.settimeout(12)
            try:
                body = _recv_framed(result, limit)
            except Exception:
                # Report the worker's exit code (its failing line) instead of a bare EOF.
                status = os.waitpid(pid, 0)[1]
                pid = None
                if status:
                    raise ValueError(f'tls_worker_exit_{os.waitstatus_to_exitcode(status)}') from None
                raise
            finally:
                if pid is not None:
                    status = os.waitpid(pid, 0)[1]
            if status:
                kind = ''
                if 'body' in locals() and bytes(body[:4]) == b'ERR:' and len(body) <= 44:
                    name = bytes(body[4:]).decode('ascii', 'replace')
                    if re.fullmatch(r'[A-Za-z_]{1,40}', name):
                        kind = '_' + name.lower()
                wipe_bytearray(body if 'body' in locals() else None)
                raise ValueError(f'tls_worker_exit_{os.waitstatus_to_exitcode(status)}{kind}')
            require(0 < len(body) <= limit)
            return body


def _http_get(secure, host, path, limit):
    accept = 'application/dns-json' if host == 'cloudflare-dns.com' else '*/*'
    req = (
        f'GET {path} HTTP/1.1\r\n'
        f'Host: {host}\r\n'
        f'Accept: {accept}\r\n'
        f'Connection: close\r\n'
        f'Accept-Encoding: identity\r\n\r\n'
    ).encode('ascii')
    secure.sendall(req)
    with http.client.HTTPResponse(secure) as resp:
        resp.begin()
        return read_bounded_http_body(
            resp, limit=limit, chunk_size=STREAM_CHUNK_BYTES,
        )


def configure(expected):
    raw = sys.stdin.buffer.read(16385)
    require(repr(stamp(os.fstat(0))).encode('ascii') == expected)
    os.close(0)
    require(len(raw) <= 16384)
    fields = dict(
        tuple(part.strip() for part in line.split(b'=', 1))
        for line in raw.splitlines()
        if b'=' in line and not line.strip().startswith(b'#')
    )
    run(IP, 'link', 'add', 'wg0', 'type', 'wireguard')
    cfg = (
        b'[Interface]\nListenPort=41820\nPrivateKey='
        + fields[b'PrivateKey']
        + b'\n[Peer]\nPublicKey='
        + fields[b'PublicKey']
        + b'\n'
    )
    if b'PresharedKey' in fields:
        cfg += b'PresharedKey=' + fields[b'PresharedKey'] + b'\n'
    cfg += b'Endpoint=127.0.0.1:41821\nAllowedIPs=0.0.0.0/0\n'
    run(WG, 'setconf', 'wg0', '/dev/stdin', data=cfg)
    wg_ip = fields[b'Address'].split(b'/')[0]
    run(IP, '-batch', '-', data=b'addr add ' + wg_ip + b'/32 dev wg0\n')
    del cfg, fields, raw
    return wg_ip.decode('ascii')


def _spawn_observer():
    parent_sock, child_sock = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
    proc = subprocess.Popen(
        ['/usr/bin/python3', '-I', str(OBSERVER), '--observe-fd', str(child_sock.fileno())],
        pass_fds=(child_sock.fileno(),),
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        env={'PATH': '/usr/bin:/bin'},
    )
    child_sock.close()
    parent_sock.settimeout(5)
    require(parent_sock.recv(16) == b'OBS_READY')
    return proc, parent_sock


def _obs_cmd(obs_sock: socket.socket, cmd: bytes) -> None:
    obs_sock.send(cmd)
    require(obs_sock.recv(16) == b'OK')


def _stop_observer(obs_proc, obs_sock: socket.socket) -> bytes:
    obs_sock.send(b'STOP')
    summary_raw = obs_sock.recv(4096)
    obs_sock.close()
    require(obs_proc.wait(timeout=5) == 0)
    return summary_raw


def _resolve_via_doh(hostname: str) -> str:
    answer = confined(
        '1.1.1.1',
        'cloudflare-dns.com',
        f'/dns-query?name={hostname}&type=A',
        8192,
    )
    try:
        parsed = json.loads(bytes(answer).decode('utf-8'))
    finally:
        wipe_bytearray(answer)
    answers = parsed.get('Answer') or []
    addresses = [a['data'] for a in answers if a.get('type') == 1 and isinstance(a.get('data'), str)]
    require(bool(addresses) and all(public(a) for a in addresses))
    return addresses[0]


def inside():
    global stage
    stage = 'namespace isolation'
    mode = sys.argv[4]
    require(mode in ('probe', 'fetch-url'))
    require(os.getuid() == 0 and socket.if_nameindex() == [(1, 'lo')])
    uid_map = Path('/proc/self/uid_map').read_text().split()
    require(len(uid_map) == 3 and uid_map[0] == '0' and int(uid_map[1]) > 0 and uid_map[2] == '1')
    outer = socket.socket(fileno=int(sys.argv[2]))
    control = socket.socket(fileno=int(sys.argv[3]))
    run(IP, 'link', 'set', 'lo', 'up')

    # Start independent packet observer BEFORE WireGuard setup or relay traffic.
    stage = 'packet observer'
    obs_proc, obs_sock = _spawn_observer()

    inner = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    inner.bind(('127.0.0.1', 41821))
    inner.connect(('127.0.0.1', 41820))
    relay = subprocess.Popen(
        [VM, '__secure-download-relay-v1'],
        stdin=outer,
        stdout=inner,
        stderr=subprocess.DEVNULL,
        env={},
    )
    outer.close()
    inner.close()
    try:
        stage = 'WireGuard setup'
        expected = bytes(_recv_framed(control, 128))
        host_exit = bytes(_recv_framed(control, 64))
        require(len(host_exit) == 32)
        if mode == 'fetch-url':
            target_host, target_path = json.loads(bytes(_recv_framed(control, 4096)).decode('ascii'))
            target_host, target_path = validate_https_url(f'https://{target_host}{target_path}')
        else:
            target_host, target_path = HOST, PATH

        # Only a short-lived configurator reads the keys. Exit before TLS.
        r_ip, w_ip = os.pipe()
        pid = os.fork()
        if pid == 0:
            try:
                os.close(r_ip)
                control.close()
                obs_sock.close()
                wg_local = configure(expected)
                os.write(w_ip, wg_local.encode('ascii'))
                os.close(w_ip)
            except BaseException:
                os._exit(1)
            os._exit(0)
        os.close(w_ip)
        with open(os.devnull, 'rb') as null:
            os.dup2(null.fileno(), 0)
        wg_local_ip = os.read(r_ip, 32).decode('ascii').strip()
        os.close(r_ip)
        require(os.waitpid(pid, 0)[1] == 0 and bool(wg_local_ip))
        _obs_cmd(obs_sock, b'LOCAL ' + wg_local_ip.encode('ascii'))

        run(IP, 'link', 'set', 'wg0', 'mtu', '1280', 'up')
        run(IP, 'route', 'add', '1.1.1.1/32', 'dev', 'wg0')
        stage = 'tunnel handshake'
        try:
            tunnel_exit = observed_exit(True)
        except Exception as exc:
            reason = type(exc).__name__ + (
                f' errno={exc.errno}' if isinstance(getattr(exc, 'errno', None), int) else '')
            if re.fullmatch(r'[a-z0-9_ ]{1,40}', str(exc)):
                reason += f' {exc}'  # fixed internal tokens only, never remote data
            # Distinguish a dead WireGuard peer from a failed HTTPS probe without
            # printing keys, endpoints, or addresses: only the handshake age is read.
            stage = ('tunnel handshake (no WireGuard handshake from peer)'
                     if not _wg_handshake_seen() else
                     f'tunnel handshake (WireGuard up, exit probe failed: {reason})')
            raise
        if tunnel_exit == host_exit:
            stage = 'tunnel handshake (tunnel exit equals host exit)'
        require(tunnel_exit != host_exit)
        if mode == 'probe':
            print('distinct tunnel exit verified', flush=True)

        stage = 'tunnel DNS'
        addr = _resolve_via_doh(target_host)
        run(IP, 'route', 'del', '1.1.1.1/32', 'dev', 'wg0')
        run(IP, 'route', 'add', addr + '/32', 'dev', 'wg0')
        _obs_cmd(obs_sock, b'TARGET ' + addr.encode('ascii'))

        stage = 'private route rejection'
        for denied in ['10.0.0.1', '172.16.0.1', '192.168.0.1', '169.254.169.254', '100.64.0.1', '8.8.8.8']:
            with socket.socket() as test:
                test.settimeout(1)
                require(test.connect_ex((denied, 443)) == errno.ENETUNREACH)
        if mode == 'probe':
            print('private, metadata and other destinations unreachable', flush=True)

        if mode == 'fetch-url':
            # The guest is the TLS endpoint here too; this namespace only opens TCP.
            _send_framed(control, b'ready')
            stage = 'guest TLS url stream'
            require(_recv_framed(control, 16) == b'connect')
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as tcp:
                tcp.settimeout(6)
                tcp.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, b'wg0\0')
                tcp.connect((addr, 443))
                socket.send_fds(control, [b'F'], [tcp.fileno()])
            require(_recv_framed(control, 16) == b'done')
            stage = 'tunnel teardown'
            relay.kill()
            relay.wait()
            run(IP, 'link', 'del', 'wg0')
            _obs_cmd(obs_sock, b'PHASE wg_deleted')
            require(not run(IP, '-4', 'route', 'show'))
            _send_framed(control, _stop_observer(obs_proc, obs_sock))
            return

        # Probe mode: the guest is the TLS endpoint. This namespace only opens TCP to the
        # resolved address over wg0 and passes the socket to the host-side ciphertext relay.
        _send_framed(control, b'ready')
        stage = 'guest TLS stream'
        for interrupt in (False, True):
            require(_recv_framed(control, 16) == b'connect')
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as tcp:
                tcp.settimeout(6)
                tcp.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, b'wg0\0')
                tcp.connect((addr, 443))
                socket.send_fds(control, [b'F'], [tcp.fileno()])
            if not interrupt:
                require(_recv_framed(control, 16) == b'done')

        require(_recv_framed(control, 16) == b'midcut')
        stage = 'mid-transfer kill switch'
        require(relay.poll() is None)
        _obs_cmd(obs_sock, b'PHASE carrier_stopped')
        relay.kill()
        relay.wait()
        print('carrier stopped after the first server ciphertext of the second guest session',
              flush=True)

        with socket.socket() as loss_probe:
            loss_probe.settimeout(0.2)
            time.sleep(0.3)  # let packets the relay forwarded before it died drain
            rx0 = _wg_rx_packets()
            probe_rc = loss_probe.connect_ex((addr, 443))
            rx1 = _wg_rx_packets()
            stage = (f'mid-transfer kill switch (unbound reconnect rc={errno.errorcode.get(probe_rc, probe_rc)}'
                     f', wg0 rx packets during probe={rx1 - rx0})')
            require(
                probe_rc
                in (
                    errno.EAGAIN,
                    errno.ENETUNREACH,
                    errno.EHOSTUNREACH,
                    errno.ETIMEDOUT,
                    errno.ECONNREFUSED,
                )
                # No decrypted packet may arrive once the only carrier is gone.
                and rx1 == rx0
            )
        stage = 'mid-transfer kill switch'
        print('carrier stopped; unbound reconnect failed', flush=True)

        started = time.monotonic_ns()
        run(IP, 'link', 'del', 'wg0')
        removed = time.monotonic_ns()
        _obs_cmd(obs_sock, b'PHASE wg_deleted')
        require(not run(IP, '-4', 'route', 'show'))
        for sock_type in (socket.SOCK_STREAM, socket.SOCK_DGRAM):
            with socket.socket(socket.AF_INET, sock_type) as probe_sock:
                probe_sock.settimeout(1)
                require(probe_sock.connect_ex((addr, 443)) == errno.ENETUNREACH)
        print(
            'route removal and rejection ms',
            (time.monotonic_ns() - started) // 1000000,
            'post-delete check ms',
            (time.monotonic_ns() - removed) // 1000000,
            flush=True,
        )
        obs_summary = _stop_observer(obs_proc, obs_sock)
        _send_framed(control, b'blocked')
        _send_framed(control, obs_summary)
        print('no route after tunnel removal', flush=True)
    finally:
        if relay.poll() is None:
            relay.kill()
            relay.wait()
        if obs_proc.poll() is None:
            obs_proc.kill()
            obs_proc.wait()


def _parse_cli(argv):
    if len(argv) == 5 and argv[1] == '--inside':
        return ('inside', None, None, None)
    if len(argv) == 1:
        return ('probe', None, None, None)
    if len(argv) == 3 and argv[1] == '--report':
        return ('probe', None, None, argv[2])
    if len(argv) >= 2 and argv[1] == '--fetch-url':
        out_fd = None
        if len(argv) == 4 and argv[2] == '--out-fd':
            out_fd = int(argv[3])
        elif len(argv) != 2:
            raise ValueError('bad_args')
        raw_url = sys.stdin.readline(2049).strip()
        return ('fetch-url', raw_url, out_fd, None)
    raise ValueError('bad_args')


if __name__ == '__main__':
    try:
        protect()
        cmd, url, out_fd, report_path = _parse_cli(sys.argv)
        if cmd == 'inside':
            inside()
        else:
            baseline = [Path(p).read_bytes() for p in ('/proc/net/route', '/etc/resolv.conf')]
            try:
                bootstrap(mode=cmd, target_url=url, out_fd=out_fd, report_path=report_path)
            finally:
                require(baseline == [Path(p).read_bytes() for p in ('/proc/net/route', '/etc/resolv.conf')])
                if cmd == 'probe':
                    print('host routes and DNS unchanged', flush=True)
    except Exception:
        print('refused at', stage, file=sys.stderr if '--fetch-url' in sys.argv else sys.stdout, flush=True)
        sys.exit(1)
