"""Offline end-to-end check of the download VM's ciphertext path (guest TLS G4/G6), one VM.

No internet or VPN. The host side of tools/download_gateway.py (_relay_tls) is connected to a
loopback `openssl s_server` that presents a throwaway certificate for the fixed host name.
The guest's TLS client must reject it (unknown CA) through the full path: guest TCP -> mock
network 443 -> session manager -> host relay -> local server. Checks:
  * the relay saw ciphertext both ways and no plaintext marker,
  * the server received a fatal alert from the guest (certificate refused),
  * the VM delivered nothing and was disposed.
"""
import os
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from download_gateway import HOST, LAUNCHER, PATH, ROOT, VM, _relay_tls  # noqa: E402
from check_mock_net import check_scopes_clean  # noqa: E402


def sh(*args, cwd):
    subprocess.run(args, cwd=cwd, check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def main():
    for command in ('secure-fetch-vpn', 'secure-fetch-url'):
        run_case(command)


def run_case(command):
    with tempfile.TemporaryDirectory() as tmp:
        d = Path(tmp)
        sh('openssl', 'req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256',
           '-nodes', '-days', '1', '-subj', f'/CN={HOST}', '-addext', f'subjectAltName=DNS:{HOST}',
           '-keyout', 'srv.key', '-out', 'srv.pem', cwd=d)
        with socket.socket() as s:
            s.bind(('127.0.0.1', 0))
            port = s.getsockname()[1]
        log = open(d / 'server.log', 'wb')
        server = subprocess.Popen(
            ['openssl', 's_server', '-accept', f'127.0.0.1:{port}', '-tls1_3',
             '-cert', 'srv.pem', '-key', 'srv.key', '-WWW'],
            cwd=d, stdin=subprocess.DEVNULL, stdout=log, stderr=subprocess.STDOUT)
        try:
            for _ in range(50):
                try:
                    tcp = socket.create_connection(('127.0.0.1', port), timeout=1)
                    break
                except OSError:
                    time.sleep(0.05)
            else:
                raise RuntimeError('server did not start')
            uid = os.getuid()
            env = {'PATH': '/usr/bin:/bin', 'LANG': 'C.UTF-8',
                   'XDG_RUNTIME_DIR': f'/run/user/{uid}',
                   'DBUS_SESSION_BUS_ADDRESS': f'unix:path=/run/user/{uid}/bus'}
            left, right = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
            with tcp, left, right:
                left.settimeout(12)
                left.sendall(LAUNCHER)
                with subprocess.Popen([VM, command], stdin=right,
                                      stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                      cwd=ROOT, env=env) as vm:
                    right.close()
                    assert left.recv(8) == b'TLS1', 'guest did not request a TLS session'
                    target = f'{int(time.time())}\n{HOST}\n{PATH}\n{os.urandom(32).hex()}\n'
                    left.send(b'T' + target.encode('ascii'))
                    stats = _relay_tls(left, tcp, None, False, vm)
                    out, err = vm.communicate(timeout=15)
                # A refused session must not leave a download envelope behind.
                left.setblocking(False)
                try:
                    left_over = left.recv(1)
                except BlockingIOError:
                    left_over = b''
                assert not left_over, 'refused session emitted data'
        finally:
            server.kill()
            server.wait()
            log.close()
        check_scopes_clean()
        text = (d / 'server.log').read_bytes() if (d / 'server.log').exists() else b''
    assert stats['up'] > 0 and stats['down'] > 0, stats
    assert stats['plaintext_markers'] == 0, stats
    assert vm.returncode != 0 and b'SESSION disposed:' in out and b'INPUT verified:' not in out, \
        (vm.returncode, out[-300:], err[-300:])
    # TLS alert 48 (unknown_ca) sent by the guest after it checked the server chain.
    assert b'alert unknown ca' in text and b'alert number 48' in text, 'no unknown_ca alert'
    print(f'download stream ({command}): guest refused an untrusted server through the ciphertext relay;'
          f" up={stats['up']} down={stats['down']} polls={stats['polls']};"
          ' no plaintext on the host; nothing delivered; VM disposed')


if __name__ == '__main__':
    main()
