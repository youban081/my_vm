"""Independent zero-PII packet observer for isolated download network namespaces.

Captures raw frames via AF_PACKET inside the isolated network namespace in a
separate process from the TLS worker and UDP relay, classifying traffic by
interface, protocol, port, and destination policy without recording any IP
addresses, hostnames, URLs, keys, or packet payloads.
"""
import ctypes
import ipaddress
import json
import os
import resource
import select
import signal
import socket
import struct
import sys

ETH_P_ALL = 0x0003
ETH_P_IP = 0x0800
ETH_P_IPV6 = 0x86DD
ARPHRD_ETHER = 1
ARPHRD_LOOPBACK = 772
ARPHRD_NONE = 65534

WG_LOCAL_PORTS = frozenset((41820, 41821))


def is_forbidden_ipv4(ip_bytes: bytes) -> bool:
    """Return True if the 4-byte IPv4 address is non-public or special-purpose."""
    if len(ip_bytes) != 4:
        return True
    ip = ipaddress.IPv4Address(ip_bytes)
    return not (ip.is_global and not ip.is_multicast and not ip.is_reserved)


def parse_l3_frame(data: bytes, hatype: int, proto: int) -> tuple[int, bytes]:
    """Strip link-layer header if present and return (ethertype, l3_payload)."""
    if hatype == ARPHRD_NONE:
        if not data:
            return (0, b'')
        ver = data[0] >> 4
        if ver == 4:
            return (ETH_P_IP, data)
        if ver == 6:
            return (ETH_P_IPV6, data)
        return (proto, data)
    if hatype in (ARPHRD_ETHER, ARPHRD_LOOPBACK):
        if len(data) < 14:
            return (0, b'')
        eth_type = struct.unpack('!H', data[12:14])[0]
        return (eth_type, data[14:])
    return (proto, data)


class PacketClassifier:
    """Aggregate-only packet policy verifier. Retains zero PII."""

    def __init__(self, wg_local_ip: bytes | None = None):
        self._wg_local_ip = wg_local_ip
        self._allowed_public: set[bytes] = {socket.inet_aton('1.1.1.1')}
        self.phase = 'active'
        # Remote hosts that sent unsolicited packets into the tunnel (bounded).
        self._unsolicited: set[bytes] = set()
        self.counts = {
            'total_packets': 0,
            'wg_ipv4': 0,
            'wg_tcp_443': 0,
            'wg_tcp_other': 0,
            'wg_udp': 0,
            'wg_other_proto': 0,
            'wg_ipv6': 0,
            'wg_forbidden_dst': 0,
            'wg_unexpected_dst': 0,
            'wg_unsolicited_inbound': 0,
            'wg_rst_to_unsolicited': 0,
            'lo_wg_udp': 0,
            'lo_non_wg_udp': 0,
            'lo_cleartext_tcp': 0,
            'lo_ipv6': 0,
            'lo_other_proto': 0,
            'unexpected_iface': 0,
            'post_carrier_stop_wg': 0,
            'post_delete_packets': 0,
        }

    def set_wg_local_ip(self, addr: str) -> None:
        self._wg_local_ip = socket.inet_aton(addr)

    def set_allowed_target(self, addr: str) -> None:
        """Replace allowed public destination with the single resolved target IP."""
        raw = socket.inet_aton(addr)
        if is_forbidden_ipv4(raw):
            raise ValueError('forbidden target IP')
        self._allowed_public = {raw}

    def set_phase(self, phase: str) -> None:
        if phase not in ('active', 'carrier_stopped', 'wg_deleted'):
            raise ValueError('invalid observer phase')
        self.phase = phase
        if phase == 'wg_deleted':
            self._allowed_public.clear()

    def observe(self, ifname: str, hatype: int, proto: int, data: bytes) -> None:
        self.counts['total_packets'] += 1
        eth_type, payload = parse_l3_frame(data, hatype, proto)

        if self.phase == 'wg_deleted':
            self.counts['post_delete_packets'] += 1

        if ifname == 'wg0':
            if self.phase == 'carrier_stopped':
                self.counts['post_carrier_stop_wg'] += 1
            self._observe_wg(eth_type, payload)
        elif ifname == 'lo':
            self._observe_lo(eth_type, payload)
        else:
            self.counts['unexpected_iface'] += 1

    def _observe_wg(self, eth_type: int, payload: bytes) -> None:
        if eth_type == ETH_P_IPV6:
            self.counts['wg_ipv6'] += 1
            return
        if eth_type != ETH_P_IP or len(payload) < 20:
            self.counts['wg_other_proto'] += 1
            return
        ihl = (payload[0] & 0x0F) * 4
        if ihl < 20 or len(payload) < ihl:
            self.counts['wg_other_proto'] += 1
            return
        self.counts['wg_ipv4'] += 1
        ip_proto = payload[9]
        src_ip = payload[12:16]
        dst_ip = payload[16:20]

        # Inspect remote endpoint (outbound dst or inbound src).
        if self._wg_local_ip is not None and dst_ip == self._wg_local_ip:
            remote_ip = src_ip
        else:
            remote_ip = dst_ip

        l4 = payload[ihl:]
        inbound = self._wg_local_ip is not None and dst_ip == self._wg_local_ip
        if is_forbidden_ipv4(remote_ip):
            self.counts['wg_forbidden_dst'] += 1
        elif remote_ip not in self._allowed_public:
            # A shared VPN exit can deliver unsolicited packets (scans, stale flows) to the
            # tunnel address. The kernel answers a TCP one with a bare RST inside the tunnel.
            # Both are counted on their own; any other traffic to an unexpected host is a
            # failure.
            if inbound:
                self.counts['wg_unsolicited_inbound'] += 1
                if len(self._unsolicited) < 64:
                    self._unsolicited.add(remote_ip)
                return
            if (ip_proto == 6 and len(l4) >= 14 and l4[13] & 0x04
                    and remote_ip in self._unsolicited):
                self.counts['wg_rst_to_unsolicited'] += 1
                return
            self.counts['wg_unexpected_dst'] += 1

        if ip_proto == 6 and len(l4) >= 4:
            sport, dport = struct.unpack('!HH', l4[:4])
            if sport == 443 or dport == 443:
                self.counts['wg_tcp_443'] += 1
            else:
                self.counts['wg_tcp_other'] += 1
        elif ip_proto == 17:
            self.counts['wg_udp'] += 1
        else:
            self.counts['wg_other_proto'] += 1

    def _observe_lo(self, eth_type: int, payload: bytes) -> None:
        if eth_type == ETH_P_IPV6:
            self.counts['lo_ipv6'] += 1
            return
        if eth_type != ETH_P_IP or len(payload) < 20:
            self.counts['lo_other_proto'] += 1
            return
        ihl = (payload[0] & 0x0F) * 4
        if ihl < 20 or len(payload) < ihl:
            self.counts['lo_other_proto'] += 1
            return
        ip_proto = payload[9]
        l4 = payload[ihl:]
        if ip_proto == 17 and len(l4) >= 12:
            sport, dport = struct.unpack('!HH', l4[:4])
            wg_hdr = l4[8:12]
            if (
                frozenset((sport, dport)) == WG_LOCAL_PORTS
                and wg_hdr[0] in (1, 2, 3, 4)
                and wg_hdr[1:4] == b'\x00\x00\x00'
            ):
                self.counts['lo_wg_udp'] += 1
            else:
                self.counts['lo_non_wg_udp'] += 1
        elif ip_proto == 6:
            self.counts['lo_cleartext_tcp'] += 1
        else:
            self.counts['lo_other_proto'] += 1

    def invariants_ok(self) -> bool:
        c = self.counts
        return (
            c['wg_tcp_443'] > 0
            and c['lo_wg_udp'] > 0
            and c['wg_tcp_other'] == 0
            and c['wg_udp'] == 0
            and c['wg_ipv6'] == 0
            and c['wg_forbidden_dst'] == 0
            and c['wg_unexpected_dst'] == 0
            and c['lo_cleartext_tcp'] == 0
            and c['lo_non_wg_udp'] == 0
            and c['lo_ipv6'] == 0
            and c['unexpected_iface'] == 0
            and c['post_delete_packets'] == 0
        )

    def summary(self) -> dict:
        return {
            'independent_packet_capture': True,
            'invariants_ok': self.invariants_ok(),
            'counts': dict(self.counts),
        }


def _run_observer(ctrl_fd: int) -> int:
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    if ctypes.CDLL(None).prctl(4, 0, 0, 0, 0) != 0:
        return 2
    signal.alarm(55)
    ctrl = socket.socket(fileno=ctrl_fd)
    raw = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(ETH_P_ALL))
    raw.setblocking(False)
    classifier = PacketClassifier()
    with ctrl, raw:
        ctrl.send(b'OBS_READY')
        running = True
        while running:
            readable, _, _ = select.select([raw, ctrl], [], [], 0.25)
            if raw in readable:
                while True:
                    try:
                        pkt, addr = raw.recvfrom(2048)
                    except BlockingIOError:
                        break
                    ifname, proto, _pkttype, hatype, _hw = addr
                    classifier.observe(ifname, hatype, proto, pkt)
            if ctrl in readable:
                msg = ctrl.recv(256)
                if not msg or msg == b'STOP':
                    running = False
                    break
                if msg.startswith(b'LOCAL '):
                    classifier.set_wg_local_ip(msg[6:].decode('ascii'))
                    ctrl.send(b'OK')
                elif msg.startswith(b'TARGET '):
                    classifier.set_allowed_target(msg[7:].decode('ascii'))
                    ctrl.send(b'OK')
                elif msg.startswith(b'PHASE '):
                    classifier.set_phase(msg[6:].decode('ascii'))
                    ctrl.send(b'OK')
                else:
                    return 3
        # Drain any remaining buffered packets before reporting.
        while True:
            try:
                pkt, addr = raw.recvfrom(2048)
            except BlockingIOError:
                break
            ifname, proto, _pkttype, hatype, _hw = addr
            classifier.observe(ifname, hatype, proto, pkt)
        ctrl.send(json.dumps(classifier.summary(), sort_keys=True).encode('ascii'))
    return 0


if __name__ == '__main__':
    if len(sys.argv) == 3 and sys.argv[1] == '--observe-fd':
        sys.exit(_run_observer(int(sys.argv[2])))
    sys.exit(2)
