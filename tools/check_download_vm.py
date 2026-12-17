"""Two sequential KVM boots with pinned synthetic input. No Internet or vault."""
import hashlib
import os
import socket
import subprocess
import tempfile
from pathlib import Path

from analysis import ROOT, VM, Session, decode, describe, metadata
from check_mock_net import check_scopes_clean

BODY = b'#!/bin/sh\nexit 23\n'


def fetch(client, cancel=False):
    uid = os.getuid()
    env = {'PATH': '/usr/bin:/bin', 'LANG': 'C.UTF-8',
           'XDG_RUNTIME_DIR': f'/run/user/{uid}',
           'DBUS_SESSION_BUS_ADDRESS': f'unix:path=/run/user/{uid}/bus'}
    receiver, endpoint = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
    with receiver, endpoint:
        receiver.settimeout(2)
        receiver.sendall(client)
        if cancel:
            receiver.sendall(b'!')
        result = subprocess.run([VM, 'secure-fetch-sim'], stdin=endpoint, env=env,
                                cwd=ROOT, capture_output=True, timeout=40)
        endpoint.close()
        check_scopes_clean()
        try:
            packet = receiver.recv(40 + 8192 + 1)
        except ConnectionResetError:
            packet = b''
        if result.returncode:
            assert not packet
            return None, result.stderr[-300:]
        report = decode(result.stdout.decode('ascii'), result.stderr.decode('ascii'),
                        metadata(), describe(client), mock_net=True)
        assert report['host']['disposal'] == 'confirmed'
        assert report['guest']['exit_code'] == 0
        assert report['host']['netsim']['http'] == 1
        assert packet[:4] == b'DLF1'
        assert int.from_bytes(packet[4:8], 'little') == len(packet) - 40 == len(BODY)
        assert packet[8:40] == hashlib.sha256(packet[40:]).digest()
        assert packet[40:] == BODY
        assert not receiver.recv(1)
        print('mock download peak bytes', report['host']['worker_peak_bytes'])
        return packet[40:], None


def main():
    if not __debug__:
        raise RuntimeError('assertions required')
    check_scopes_clean()
    with tempfile.TemporaryDirectory() as directory:
        path = Path(directory) / 'client'
        subprocess.run(['/usr/bin/gcc', '-Os', '-s', '-Wall', '-Wextra', '-Werror',
                        '-o', path, 'guest/apps/fetch-demo.c'], cwd=ROOT, check=True)
        path.chmod(0o600)
        client = path.read_bytes()
    data, error = fetch(client)
    assert data == BODY, error
    result = Session(data=data).finish()
    assert result['host']['disposal'] == 'confirmed'
    assert result['host']['network_mode'] == 'offline' and not result['host']['network_device']
    assert result['input']['sha256'] == hashlib.sha256(BODY).hexdigest()
    assert result['guest']['exit_code'] == 23
    check_scopes_clean()
    print('offline analysis peak bytes', result['host']['worker_peak_bytes'])
    assert fetch(client + b'x')[0] is None
    assert fetch(client, cancel=True)[0] is None
    print('download handoff, disposal, tamper and cancellation checks passed')


if __name__ == '__main__':
    main()
