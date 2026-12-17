"""Local check of the in-guest TLS client (guest/apps/tls-probe.c), no internet.

Builds the probe statically against the pinned Mbed TLS archives (tools/prepare_guest_tls.py),
starts a loopback `openssl s_server` with a throwaway CA, and checks that:
  * a valid TLS 1.3 server with the right name delivers the body,
  * an untrusted CA, a wrong host name, and a TLS 1.2-only server are refused,
  * refusals print fixed text only.
The probe is project code built here; no downloaded program is executed.
"""
from pathlib import Path
import os
import socket
import subprocess
import sys
import tempfile
import time

ROOT = Path(__file__).resolve().parents[1]
LIBS = ROOT / '.cache/guest-tls-root'
BODY = b'synthetic-harmless-body-1234\n'


def sh(*args, cwd):
    subprocess.run(args, cwd=cwd, check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def make_certs(d):
    for name in ('ca', 'other'):
        sh('openssl', 'req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256',
           '-nodes', '-days', '2', '-subj', f'/CN={name}', '-keyout', f'{name}.key',
           '-out', f'{name}.pem', cwd=d)
    sh('openssl', 'req', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256', '-nodes',
       '-subj', '/CN=tls.test', '-keyout', 'srv.key', '-out', 'srv.csr', cwd=d)
    (d / 'ext').write_text('subjectAltName=DNS:tls.test\n')
    sh('openssl', 'x509', '-req', '-in', 'srv.csr', '-CA', 'ca.pem', '-CAkey', 'ca.key',
       '-CAcreateserial', '-days', '1', '-extfile', 'ext', '-out', 'srv.pem', cwd=d)
    (d / 'index.txt').write_bytes(BODY)


def build(d, ca):
    lib = LIBS / 'usr/lib/x86_64-linux-gnu'
    out = d / f'probe-{ca}'
    subprocess.run(['/usr/bin/gcc', '-std=c23', '-Os', '-Wall', '-Wextra', '-Werror',
                    '-Wconversion', '-Wshadow', '-Wformat=2', f'-DCA_BUNDLE="{d / (ca + ".pem")}"',
                    '-I', str(LIBS / 'usr/include'), str(ROOT / 'guest/apps/tls-probe.c'),
                    '-o', str(out), str(lib / 'libmbedtls.a'), str(lib / 'libmbedx509.a'),
                    str(lib / 'libmbedcrypto.a')], check=True)
    return out


def free_port():
    with socket.socket() as s:
        s.bind(('127.0.0.1', 0))
        return s.getsockname()[1]


def run_case(d, probe, host, tls_flag):
    port = free_port()
    server = subprocess.Popen(
        ['openssl', 's_server', '-quiet', '-accept', f'127.0.0.1:{port}', tls_flag,
         '-cert', 'srv.pem', '-key', 'srv.key', '-WWW'],
        cwd=d, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        for _ in range(50):
            try:
                tcp = socket.create_connection(('127.0.0.1', port), timeout=1)
                break
            except OSError:
                time.sleep(0.05)
        else:
            raise RuntimeError('server did not start')
        with tcp:
            tcp.settimeout(None)  # blocking fd: the probe's transport expects blocking reads
            r, w = os.pipe()

            def _bind_fd3():
                if w != 3:
                    os.dup2(w, 3)
                os.set_inheritable(3, True)
                os.closerange(4, 1024)

            proc = subprocess.Popen([str(probe), host, '/index.txt'], stdin=tcp, stdout=tcp,
                                    stderr=subprocess.PIPE, close_fds=False, preexec_fn=_bind_fd3)
            os.close(w)
            with open(r, 'rb') as f:
                body = f.read(80_000)
            _, err = proc.communicate(timeout=20)
            return proc.returncode, body, err
    finally:
        server.kill()
        server.wait()


def main():
    if not (LIBS / 'usr/include/mbedtls/ssl.h').exists():
        sys.exit('run tools/prepare_guest_tls.py first (verified Mbed TLS packages)')
    with tempfile.TemporaryDirectory() as tmp:
        d = Path(tmp)
        make_certs(d)
        good, untrusted = build(d, 'ca'), build(d, 'other')
        cases = [
            ('valid TLS 1.3', good, 'tls.test', '-tls1_3', 0, None),
            ('untrusted CA', untrusted, 'tls.test', '-tls1_3', 1, b'TLS refused: certificate\n'),
            ('wrong host name', good, 'other.test', '-tls1_3', 1, b'TLS refused: certificate\n'),
            ('TLS 1.2 only server', good, 'tls.test', '-tls1_2', 1, b'TLS refused: handshake\n'),
            ('bad host argument', good, 'Bad_Host', '-tls1_3', 1, b'TLS refused: arguments\n'),
        ]
        for name, probe, host, flag, want_rc, want_err in cases:
            rc, body, err = run_case(d, probe, host, flag)
            if rc != want_rc or (want_err is not None and err != want_err):
                raise SystemExit(f'FAIL {name}: rc={rc} err={err[:80]!r}')
            if want_rc == 0 and not (body.startswith(b'HTTP/1.') and body.endswith(BODY)):
                raise SystemExit(f'FAIL {name}: body')
            if want_rc != 0 and body:
                raise SystemExit(f'FAIL {name}: plaintext leaked on refusal')
            print('ok', name, flush=True)
    print('guest TLS probe: 5 local cases passed (TLS 1.3 only, certificate and name checks)')


if __name__ == '__main__':
    main()
