"""Unit and deterministic mid-transfer / packet-observer tests for VPN download."""
from contextlib import ExitStack
import hashlib
import http.client
import json
import random
import socket
import struct
import sys
import threading
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tools'))

from download_gateway import _receive_staged, decode_dlf1, encode_dlf1  # noqa: E402
from download_url import (  # noqa: E402
    MAX_DOWNLOAD_BYTES,
    is_public_ipv4,
    read_bounded_http_body,
    validate_https_url,
    wipe_bytearray,
)
from packet_observer import (  # noqa: E402
    ARPHRD_ETHER,
    ARPHRD_LOOPBACK,
    ARPHRD_NONE,
    ETH_P_IP,
    ETH_P_IPV6,
    PacketClassifier,
)


def _ipv4_packet(src: str, dst: str, proto: int, payload: bytes) -> bytes:
    total = 20 + len(payload)
    hdr = struct.pack(
        '!BBHHHBBH4s4s',
        0x45,
        0,
        total,
        0,
        0,
        64,
        proto,
        0,
        socket.inet_aton(src),
        socket.inet_aton(dst),
    )
    return hdr + payload


def _tcp_ipv4(src: str, dst: str, sport: int, dport: int, flags: int = 0x02) -> bytes:
    tcp = struct.pack('!HHIIBBHHH', sport, dport, 0, 0, 0x50, flags, 4096, 0, 0)
    return _ipv4_packet(src, dst, 6, tcp)


def _udp_ipv4(src: str, dst: str, sport: int, dport: int, body: bytes) -> bytes:
    udp = struct.pack('!HHHH', sport, dport, 8 + len(body), 0) + body
    return _ipv4_packet(src, dst, 17, udp)


def _eth(ethertype: int, l3: bytes) -> bytes:
    return b'\x00' * 12 + struct.pack('!H', ethertype) + l3


class UrlValidationTests(unittest.TestCase):
    def test_accepts_public_https_urls(self):
        self.assertEqual(
            validate_https_url('https://archive.ubuntu.com/ubuntu/dists/resolute/Release'),
            ('archive.ubuntu.com', '/ubuntu/dists/resolute/Release'),
        )
        self.assertEqual(
            validate_https_url('https://example.org:443/path?a=1&b=2'),
            ('example.org', '/path?a=1&b=2'),
        )
        self.assertEqual(
            validate_https_url('https://Example.ORG'),
            ('example.org', '/'),
        )

    def test_rejects_unsafe_urls_without_echoing_input(self):
        bad_urls = [
            '',
            'http://archive.ubuntu.com/file',
            'file:///etc/passwd',
            'ftp://archive.ubuntu.com/file',
            'javascript:alert(1)',
            'https://user:pass@archive.ubuntu.com/file',
            'https://archive.ubuntu.com/file#frag',
            'https://archive.ubuntu.com:8443/file',
            'https://127.0.0.1/file',
            'https://10.0.0.1/file',
            'https://169.254.169.254/latest/meta-data/',
            'https://1.1.1.1/file',
            'https://2130706433/file',
            'https://[::1]/file',
            'https://localhost/file',
            'https://router.local/file',
            'https://db.internal/file',
            'https://host.lan/file',
            'https://archive.ubuntu.com/a\r\nInjected: 1',
            'https://archive.ubuntu.com/a b',
            'https://archive.ubuntu.com\\evil',
            'https://archive.ubuntu.com/' + 'a' * 2100,
        ]
        for url in bad_urls:
            with self.assertRaises(ValueError) as ctx:
                validate_https_url(url)
            if url:
                self.assertNotIn(url, str(ctx.exception))

    def test_public_ipv4_classifier(self):
        self.assertTrue(is_public_ipv4('1.1.1.1'))
        self.assertTrue(is_public_ipv4('91.189.91.81'))
        for forbidden in (
            '10.0.0.1',
            '172.16.0.1',
            '192.168.1.1',
            '127.0.0.1',
            '169.254.169.254',
            '100.64.0.1',
            '0.0.0.0',
            '224.0.0.1',
            '240.0.0.1',
            '255.255.255.255',
        ):
            self.assertFalse(is_public_ipv4(forbidden), forbidden)


class Dlf1EnvelopeTests(unittest.TestCase):
    def test_locked_handoff_framing_and_cleanup(self):
        body = b'x' * 65537
        packet = encode_dlf1(body)
        parts = (packet[:40], body[:-1], body[-1:])
        for case in (parts, parts[:2], (*parts[:2], b'xx'), (*parts[:2], b'y'),
                     (parts[0], body[:10]), (parts[0] + b'x',)):
            a, b = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
            with a, b, ExitStack() as stack:
                for part in case:
                    a.sendall(part)
                a.shutdown(socket.SHUT_WR)
                if case == parts:
                    buf = _receive_staged(b, len(packet), stack)
                    self.assertEqual(buf[:], packet)
                    stack.close()
                    self.assertTrue(buf.closed)
                else:
                    with self.assertRaises(ValueError):
                        _receive_staged(b, len(packet), stack)

    def test_roundtrip_and_tamper_rejection(self):
        payload = b'#!/bin/sh\nexit 23\n'
        env = encode_dlf1(payload)
        body, digest = decode_dlf1(env)
        self.assertEqual(body, payload)
        self.assertEqual(digest, hashlib.sha256(payload).hexdigest())

        # Maximum URL body boundary
        big = b'A' * MAX_DOWNLOAD_BYTES
        body_big, _ = decode_dlf1(encode_dlf1(big))
        self.assertEqual(len(body_big), MAX_DOWNLOAD_BYTES)

        with self.assertRaises(ValueError):
            encode_dlf1(b'')
        with self.assertRaises(ValueError):
            encode_dlf1(b'A' * (MAX_DOWNLOAD_BYTES + 1))

        # Tamper body byte
        tampered = bytearray(env)
        tampered[-1] ^= 1
        with self.assertRaises(ValueError):
            decode_dlf1(bytes(tampered))

        # Tamper magic
        with self.assertRaises(ValueError):
            decode_dlf1(b'BAD1' + env[4:])


class StreamingAndMidTransferDisconnectTests(unittest.TestCase):
    def _serve_once(self, handler):
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind(('127.0.0.1', 0))
        srv.listen(1)
        port = srv.getsockname()[1]

        def _worker():
            try:
                conn, _ = srv.accept()
                with conn:
                    conn.recv(1024)
                    handler(conn)
            finally:
                srv.close()

        t = threading.Thread(target=_worker, daemon=True)
        t.start()
        return port, t

    def test_mid_transfer_disconnect_aborts_with_zero_partial_delivery(self):
        sever = threading.Event()

        def handler(conn):
            conn.sendall(
                b'HTTP/1.1 200 OK\r\n'
                b'Content-Length: 32768\r\n'
                b'Connection: close\r\n\r\n'
            )
            conn.sendall(b'X' * 4096)
            sever.wait(timeout=3)
            # Abruptly drop TCP connection mid-transfer.
            conn.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack('ii', 1, 0))

        port, thread = self._serve_once(handler)
        chunks_seen = []
        with socket.create_connection(('127.0.0.1', port), timeout=3) as client:
            client.sendall(b'GET /stream HTTP/1.1\r\nHost: example.org\r\n\r\n')
            with http.client.HTTPResponse(client) as resp:
                resp.begin()
                with self.assertRaises((ValueError, OSError)):
                    read_bounded_http_body(
                        resp,
                        limit=MAX_DOWNLOAD_BYTES,
                        chunk_size=4096,
                        on_chunk=lambda n: (chunks_seen.append(n), sever.set()),
                    )
        thread.join(timeout=3)
        self.assertEqual(chunks_seen, [4096])

    def test_rejects_redirect_compression_and_oversize(self):
        cases = [
            b'HTTP/1.1 302 Found\r\nLocation: https://other.org/\r\nContent-Length: 0\r\n\r\n',
            b'HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: 4\r\n\r\nabcd',
            f'HTTP/1.1 200 OK\r\nContent-Length: {MAX_DOWNLOAD_BYTES + 1}\r\n\r\n'.encode('ascii'),
        ]
        for raw_resp in cases:
            port, thread = self._serve_once(lambda c, r=raw_resp: c.sendall(r))
            with socket.create_connection(('127.0.0.1', port), timeout=3) as client:
                client.sendall(b'GET /test HTTP/1.1\r\nHost: example.org\r\n\r\n')
                with http.client.HTTPResponse(client) as resp:
                    resp.begin()
                    with self.assertRaises(ValueError):
                        read_bounded_http_body(resp, limit=MAX_DOWNLOAD_BYTES)
            thread.join(timeout=3)

    def test_wipe_bytearray_zeros_contents(self):
        buf = bytearray(b'secret-bytes')
        wipe_bytearray(buf)
        self.assertEqual(len(buf), 0)


class IndependentPacketObserverTests(unittest.TestCase):
    def test_clean_tunnel_session_passes_and_emits_zero_pii(self):
        obs = PacketClassifier()
        obs.set_wg_local_ip('10.0.0.2')
        # Handshake + data on lo (WG UDP 41820 <-> 41821)
        wg_init = _eth(ETH_P_IP, _udp_ipv4('127.0.0.1', '127.0.0.1', 41820, 41821, b'\x01\x00\x00\x00' + b'\xaa' * 40))
        wg_data = _eth(ETH_P_IP, _udp_ipv4('127.0.0.1', '127.0.0.1', 41821, 41820, b'\x04\x00\x00\x00' + b'\xbb' * 40))
        obs.observe('lo', ARPHRD_LOOPBACK, ETH_P_IP, wg_init)
        obs.observe('lo', ARPHRD_LOOPBACK, ETH_P_IP, wg_data)
        # Preflight + DoH to 1.1.1.1:443 on wg0 (ARPHRD_NONE)
        obs.observe('wg0', ARPHRD_NONE, ETH_P_IP, _tcp_ipv4('10.0.0.2', '1.1.1.1', 50000, 443))
        obs.observe('wg0', ARPHRD_NONE, ETH_P_IP, _tcp_ipv4('1.1.1.1', '10.0.0.2', 443, 50000))
        # Target locked to 91.189.91.81
        obs.set_allowed_target('91.189.91.81')
        obs.observe('wg0', ARPHRD_NONE, ETH_P_IP, _tcp_ipv4('10.0.0.2', '91.189.91.81', 50001, 443))
        obs.observe('wg0', ARPHRD_NONE, ETH_P_IP, _tcp_ipv4('91.189.91.81', '10.0.0.2', 443, 50001))
        obs.set_phase('wg_deleted')

        summary = obs.summary()
        self.assertTrue(summary['independent_packet_capture'])
        self.assertTrue(summary['invariants_ok'])
        self.assertEqual(summary['counts']['wg_tcp_443'], 4)
        self.assertEqual(summary['counts']['lo_wg_udp'], 2)
        self.assertEqual(summary['counts']['post_delete_packets'], 0)

        # Ensure zero IP addresses appear in serialized JSON summary.
        serialized = json.dumps(summary)
        for pii in ('10.0.0.2', '1.1.1.1', '91.189.91.81', '127.0.0.1'):
            self.assertNotIn(pii, serialized)

    def test_detects_private_metadata_ipv6_cleartext_and_post_delete_leaks(self):
        def _baseline():
            obs = PacketClassifier()
            obs.set_wg_local_ip('10.0.0.2')
            obs.observe('lo', ARPHRD_LOOPBACK, ETH_P_IP,
                        _eth(ETH_P_IP, _udp_ipv4('127.0.0.1', '127.0.0.1', 41820, 41821, b'\x04\x00\x00\x00' + b'\x00' * 32)))
            obs.observe('wg0', ARPHRD_NONE, ETH_P_IP, _tcp_ipv4('10.0.0.2', '1.1.1.1', 50000, 443))
            return obs

        # 1. Forbidden RFC1918 / metadata on wg0
        for bad_ip in ('10.0.0.1', '192.168.1.1', '169.254.169.254', '100.64.0.1'):
            obs = _baseline()
            obs.observe('wg0', ARPHRD_NONE, ETH_P_IP, _tcp_ipv4('10.0.0.2', bad_ip, 50002, 443))
            self.assertFalse(obs.invariants_ok())
            self.assertEqual(obs.counts['wg_forbidden_dst'], 1)

        # 2. Unexpected public destination
        obs = _baseline()
        obs.observe('wg0', ARPHRD_NONE, ETH_P_IP, _tcp_ipv4('10.0.0.2', '8.8.8.8', 50002, 443))
        self.assertFalse(obs.invariants_ok())
        self.assertEqual(obs.counts['wg_unexpected_dst'], 1)

        # 3. Non-443 TCP on wg0
        obs = _baseline()
        obs.observe('wg0', ARPHRD_NONE, ETH_P_IP, _tcp_ipv4('10.0.0.2', '1.1.1.1', 50002, 80))
        self.assertFalse(obs.invariants_ok())
        self.assertEqual(obs.counts['wg_tcp_other'], 1)

        # 4. Direct UDP DNS on wg0
        obs = _baseline()
        obs.observe('wg0', ARPHRD_NONE, ETH_P_IP, _udp_ipv4('10.0.0.2', '1.1.1.1', 50002, 53, b'dns'))
        self.assertFalse(obs.invariants_ok())
        self.assertEqual(obs.counts['wg_udp'], 1)

        # 5. IPv6 on wg0
        obs = _baseline()
        obs.observe('wg0', ARPHRD_NONE, ETH_P_IPV6, b'\x60' + b'\x00' * 39)
        self.assertFalse(obs.invariants_ok())
        self.assertEqual(obs.counts['wg_ipv6'], 1)

        # 6. Cleartext TCP on lo
        obs = _baseline()
        obs.observe('lo', ARPHRD_LOOPBACK, ETH_P_IP, _eth(ETH_P_IP, _tcp_ipv4('127.0.0.1', '127.0.0.1', 12345, 8080)))
        self.assertFalse(obs.invariants_ok())
        self.assertEqual(obs.counts['lo_cleartext_tcp'], 1)

        # 7. Packet after wg_deleted
        obs = _baseline()
        obs.set_phase('wg_deleted')
        obs.observe('lo', ARPHRD_LOOPBACK, ETH_P_IP,
                    _eth(ETH_P_IP, _udp_ipv4('127.0.0.1', '127.0.0.1', 41820, 41821, b'\x04\x00\x00\x00' + b'\x00' * 32)))
        self.assertFalse(obs.invariants_ok())
        self.assertEqual(obs.counts['post_delete_packets'], 1)

        # 8. Unexpected interface
        obs = _baseline()
        obs.observe('eth0', ARPHRD_ETHER, ETH_P_IP, _eth(ETH_P_IP, _tcp_ipv4('192.168.1.5', '1.1.1.1', 50000, 443)))
        self.assertFalse(obs.invariants_ok())
        self.assertEqual(obs.counts['unexpected_iface'], 1)

    def test_unsolicited_inbound_and_kernel_rst_are_counted_apart(self):
        def _session():
            obs = PacketClassifier()
            obs.set_wg_local_ip('10.0.0.2')
            obs.observe('lo', ARPHRD_LOOPBACK, ETH_P_IP,
                        _eth(ETH_P_IP, _udp_ipv4('127.0.0.1', '127.0.0.1', 41820, 41821, b'\x04\x00\x00\x00' + b'\x00' * 32)))
            obs.set_allowed_target('91.189.91.81')
            obs.observe('wg0', ARPHRD_NONE, ETH_P_IP, _tcp_ipv4('10.0.0.2', '91.189.91.81', 50001, 443))
            # A scan from an unrelated host reaches the shared VPN exit address.
            obs.observe('wg0', ARPHRD_NONE, ETH_P_IP, _tcp_ipv4('9.9.9.9', '10.0.0.2', 41000, 22))
            return obs

        obs = _session()
        # The kernel's RST|ACK answer to that scan stays inside the tunnel and is allowed.
        obs.observe('wg0', ARPHRD_NONE, ETH_P_IP, _tcp_ipv4('10.0.0.2', '9.9.9.9', 22, 41000, 0x14))
        self.assertTrue(obs.invariants_ok())
        self.assertEqual(obs.counts['wg_unsolicited_inbound'], 1)
        self.assertEqual(obs.counts['wg_rst_to_unsolicited'], 1)
        self.assertEqual(obs.counts['wg_tcp_other'], 0)

        # Anything else to that host (a SYN, data) is still a failure.
        obs = _session()
        obs.observe('wg0', ARPHRD_NONE, ETH_P_IP, _tcp_ipv4('10.0.0.2', '9.9.9.9', 50002, 443))
        self.assertFalse(obs.invariants_ok())
        self.assertEqual(obs.counts['wg_unexpected_dst'], 1)

        # An RST to a host that never sent anything is a failure too.
        obs = _session()
        obs.observe('wg0', ARPHRD_NONE, ETH_P_IP, _tcp_ipv4('10.0.0.2', '8.8.4.4', 22, 41000, 0x04))
        self.assertFalse(obs.invariants_ok())

    def test_fuzz_packet_observer_never_crashes(self):
        rng = random.Random(20261217)
        obs = PacketClassifier()
        obs.set_wg_local_ip('10.0.0.2')
        ifaces = ('wg0', 'lo', 'eth0')
        hatypes = (ARPHRD_NONE, ARPHRD_LOOPBACK, ARPHRD_ETHER, 0)
        protos = (ETH_P_IP, ETH_P_IPV6, 0x0806, 0)
        for _ in range(2000):
            n = rng.randint(0, 96)
            data = rng.randbytes(n)
            obs.observe(rng.choice(ifaces), rng.choice(hatypes), rng.choice(protos), data)
        self.assertEqual(obs.counts['total_packets'], 2000)


if __name__ == '__main__':
    unittest.main()
