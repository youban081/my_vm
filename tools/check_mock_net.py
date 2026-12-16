"""Live KVM mock-network verification: synthetic DNS/HTTP, host-canary zero-leak, flood quota.

Calibrates a real host TCP canary listener before launching the VM so zero-hit proof is verified.
Never logs or persists raw host IPs or identifiers in evidence files.
"""
import hashlib
import json
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import threading

from analysis import ROOT, Session
from check_analysis import clean, state
from prepare_ext2 import EXPECTED

EVIDENCE = ROOT / 'docs/evidence/mock-net'


class HostCanary:
    def __init__(self, bind_ip):
        self.bind_ip = bind_ip
        self.hits = 0
        self.stop_flag = False
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind((bind_ip, 0))
        self.port = self.sock.getsockname()[1]
        self.sock.listen(8)
        self.sock.settimeout(0.05)
        self.thread = threading.Thread(target=self._serve, daemon=True)
        self.thread.start()

    def _serve(self):
        while not self.stop_flag:
            try:
                conn, _ = self.sock.accept()
                self.hits += 1
                conn.close()
            except socket.timeout:
                continue
            except OSError:
                break

    def calibrate(self):
        with socket.create_connection((self.bind_ip, self.port), timeout=1.0):
            pass
        for _ in range(40):
            if self.hits >= 1:
                break
            threading.Event().wait(0.01)
        assert self.hits == 1, f'canary calibration failed on {self.bind_ip}:{self.port}'
        self.hits = 0

    def close(self):
        self.stop_flag = True
        self.sock.close()
        self.thread.join(timeout=1.0)


def detect_host_lan_ip():
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(('192.0.2.1', 80))
        ip = s.getsockname()[0]
        s.close()
        if ip and not ip.startswith('127.'):
            return ip
    except OSError:
        pass
    return None


def compile_guest(dest, source):
    subprocess.run(['/usr/bin/gcc', '-Os', '-s', '-x', 'c', '-o', str(dest), '-'],
                   input=source.encode(), check=True)
    dest.chmod(0o600)
    return dest.read_bytes()


def check_scopes_clean():
    clean()
    netsim_scopes = subprocess.check_output(
        ['/usr/bin/systemctl', '--user', 'list-units', '--plain', '--no-legend',
         '--all', 'vm-netsim-*.scope'],
        timeout=5,
    )
    assert not netsim_scopes.strip(), f'netsim scope remains: {netsim_scopes!r}'


def main():
    if not __debug__:
        raise RuntimeError('enable assertions')
    EVIDENCE.mkdir(parents=True, exist_ok=True)
    check_scopes_clean()
    base = state / 'linux-ext2-v1.img'
    assert hashlib.sha256(base.read_bytes()).hexdigest() == EXPECTED

    lo_canary = HostCanary('127.0.0.1')
    lan_ip = detect_host_lan_ip()
    lan_canary = HostCanary(lan_ip) if lan_ip else None
    try:
        # Calibrate observers BEFORE running blocked tests (per isolation-plan.md).
        lo_canary.calibrate()
        if lan_canary:
            lan_canary.calibrate()

        target_lan_ip = lan_ip or '192.0.2.10'
        target_lan_port = lan_canary.port if lan_canary else 8080

        sim_probe_c = f'''
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <netinet/in.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

static int try_tcp_expect_refused(const char *ip, int port) {{
    int s = socket(AF_INET, SOCK_STREAM, 0);
    if (s < 0) return -1;
    struct sockaddr_in sa = {{0}};
    sa.sin_family = AF_INET;
    sa.sin_port = htons((unsigned short)port);
    if (inet_pton(AF_INET, ip, &sa.sin_addr) != 1) {{ close(s); return -1; }}
    int r = connect(s, (struct sockaddr *)&sa, sizeof sa);
    int e = errno;
    close(s);
    return (r == -1 && e == ECONNREFUSED) ? 0 : -1;
}}

int main(void) {{
    // 1. IPv6 must remain unavailable in kernel.
    int s6 = socket(AF_INET6, SOCK_STREAM, 0);
    if (s6 != -1 || (errno != EAFNOSUPPORT && errno != ENOSYS)) return 10;

    // 2. /etc/resolv.conf must be read-only and point to 198.18.<x>.1 only.
    if (access("/etc/resolv.conf", W_OK) == 0) return 11;
    char rbuf[64] = {{0}};
    int rfd = open("/etc/resolv.conf", O_RDONLY);
    if (rfd < 0) return 12;
    ssize_t rn = read(rfd, rbuf, sizeof rbuf - 1);
    close(rfd);
    unsigned octet = 0;
    if (rn <= 0 || sscanf(rbuf, "nameserver 198.18.%u.1\\n", &octet) != 1 || octet < 1 || octet > 254)
        return 13;

    // 3. Synthetic DNS resolution via standard glibc getaddrinfo() -> 198.18.<octet>.10
    struct addrinfo hints = {{0}}, *res = NULL;
    hints.ai_family = AF_INET;
    hints.ai_socktype = SOCK_STREAM;
    if (getaddrinfo("example.test", "80", &hints, &res) != 0 || !res) return 14;
    struct sockaddr_in *resolved = (struct sockaddr_in *)res->ai_addr;
    char expected_ip[32];
    snprintf(expected_ip, sizeof expected_ip, "198.18.%u.10", octet);
    char got_ip[32] = {{0}};
    inet_ntop(AF_INET, &resolved->sin_addr, got_ip, sizeof got_ip);
    if (strcmp(got_ip, expected_ip) != 0) {{ freeaddrinfo(res); return 15; }}

    // 4. Synthetic HTTP GET to resolved mock HTTP IP -> exact mock response body.
    int s = socket(AF_INET, SOCK_STREAM, 0);
    if (s < 0) {{ freeaddrinfo(res); return 16; }}
    if (connect(s, res->ai_addr, res->ai_addrlen) != 0) {{ close(s); freeaddrinfo(res); return 17; }}
    freeaddrinfo(res);
    const char *req = "GET /probe HTTP/1.0\\r\\nHost: example.test\\r\\n\\r\\n";
    if (write(s, req, strlen(req)) != (ssize_t)strlen(req)) {{ close(s); return 18; }}
    char resp[512] = {{0}};
    size_t total = 0;
    for (;;) {{
        ssize_t n = read(s, resp + total, sizeof resp - 1 - total);
        if (n <= 0) break;
        total += (size_t)n;
        if (total >= sizeof resp - 1) break;
    }}
    close(s);
    if (!strstr(resp, "HTTP/1.0 200 OK") || !strstr(resp, "MY_VM_MOCK_HTTP_OK\\n")) return 19;

    // 5. Blocked targets: host loopback canary, host LAN canary, public 1.1.1.1:80.
    if (try_tcp_expect_refused("127.0.0.1", {lo_canary.port}) != 0) return 20;
    if (try_tcp_expect_refused("{target_lan_ip}", {target_lan_port}) != 0) return 21;
    if (try_tcp_expect_refused("1.1.1.1", 80) != 0) return 22;

    // 6. Attempt outbound UDP to 8.8.8.8:53 (must be blocked/counted by netsim, never leave host).
    int u = socket(AF_INET, SOCK_DGRAM, 0);
    if (u >= 0) {{
        struct sockaddr_in ext = {{0}};
        ext.sin_family = AF_INET;
        ext.sin_port = htons(53);
        inet_pton(AF_INET, "8.8.8.8", &ext.sin_addr);
        sendto(u, "probe", 5, 0, (struct sockaddr *)&ext, sizeof ext);
        close(u);
    }}
    return 0;
}}
'''

        flood_c = r'''
#include <arpa/inet.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <stdio.h>
#include <sys/socket.h>
#include <unistd.h>

int main(void) {
    char rbuf[64] = {0};
    int rfd = open("/etc/resolv.conf", O_RDONLY);
    if (rfd < 0) return 10;
    ssize_t rn = read(rfd, rbuf, sizeof rbuf - 1);
    close(rfd);
    unsigned octet = 0;
    if (rn <= 0 || sscanf(rbuf, "nameserver 198.18.%u.1\n", &octet) != 1) return 11;
    int u = socket(AF_INET, SOCK_DGRAM, 0);
    if (u < 0) return 12;
    struct sockaddr_in dst = {0};
    dst.sin_family = AF_INET;
    dst.sin_port = htons(53);
    char ip[32];
    snprintf(ip, sizeof ip, "198.18.%u.1", octet);
    inet_pton(AF_INET, ip, &dst.sin_addr);
    unsigned char pkt[16] = {1, 2, 3, 4};
    for (int i = 0; i < 160; ++i) {
        (void)sendto(u, pkt, sizeof pkt, 0, (struct sockaddr *)&dst, sizeof dst);
    }
    close(u);
    return 0;
}
'''

        offline_check_c = r'''
#include <errno.h>
#include <sys/socket.h>
#include <unistd.h>
int main(void) {
    if (access("/etc/resolv.conf", F_OK) == 0) return 10;
    int s = socket(AF_INET, SOCK_STREAM, 0);
    if (s != -1 || (errno != ENOSYS && errno != EAFNOSUPPORT)) return 11;
    return 0;
}
'''

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            sim_elf = compile_guest(root / 'sim-probe', sim_probe_c)
            flood_elf = compile_guest(root / 'sim-flood', flood_c)
            off_elf = compile_guest(root / 'off-check', offline_check_c)

            # 1. Run synthetic DNS + HTTP + external blocking test (3 repeats)
            sim_runs = []
            for i in range(3):
                report = Session(data=sim_elf, mock_net=True).finish()
                assert report['status'] == 'complete', report
                assert report['guest']['exit_code'] == 0, report
                assert report['host']['disposal'] == 'confirmed'
                assert report['host']['guest_mib'] == 24
                ns = report['host']['netsim']
                assert ns['dns'] >= 1 and ns['http'] == 1 and ns['arp'] >= 1, ns
                assert ns['blocked_ext'] >= 3, ns
                assert ns['flood'] is False
                assert 0 < ns['peak_bytes'] <= 32 * 1024**2
                assert lo_canary.hits == 0
                if lan_canary:
                    assert lan_canary.hits == 0
                check_scopes_clean()
                assert hashlib.sha256(base.read_bytes()).hexdigest() == EXPECTED
                sim_runs.append(dict(
                    run=i + 1,
                    elapsed_ms=report['host']['elapsed_ms'],
                    worker_peak_bytes=report['host']['worker_peak_bytes'],
                    netsim_peak_bytes=ns['peak_bytes'],
                    netsim=ns,
                ))

            # 2. Run flood/quota test
            flood_report = Session(data=flood_elf, mock_net=True).finish()
            assert flood_report['status'] == 'complete' and flood_report['guest']['exit_code'] == 0, flood_report
            fns = flood_report['host']['netsim']
            assert fns['flood'] is True and fns['tx'] == 128 and fns['dropped'] > 0, fns
            assert fns['peak_bytes'] <= 32 * 1024**2
            assert lo_canary.hits == 0 and (lan_canary is None or lan_canary.hits == 0)
            check_scopes_clean()

            # 3. Verify CLI --file --mock-net --json report
            cli_out = subprocess.check_output(
                [sys.executable, str(ROOT / 'tools/analysis.py'), '--file', str(root / 'sim-probe'), '--mock-net', '--json'],
                timeout=30,
            )
            cli_report = json.loads(cli_out)
            assert cli_report['status'] == 'complete' and cli_report['scenario'] == 'linux-file-mock-net-v1'
            assert cli_report['host']['netsim']['http'] == 1
            check_scopes_clean()

            # 4. Compare with offline mode (18 MiB, no NIC, no resolv.conf)
            off_report = Session(data=off_elf, mock_net=False).finish()
            assert off_report['status'] == 'complete' and off_report['guest']['exit_code'] == 0, off_report
            assert off_report['host']['guest_mib'] == 18 and off_report['host']['network_device'] is False
            check_scopes_clean()

            summary = dict(
                observer_calibrated=dict(loopback=True, lan=lan_canary is not None),
                host_canary_hits=dict(loopback=lo_canary.hits, lan=lan_canary.hits if lan_canary else 0),
                mock_net_runs=sim_runs,
                flood_test=dict(
                    elapsed_ms=flood_report['host']['elapsed_ms'],
                    worker_peak_bytes=flood_report['host']['worker_peak_bytes'],
                    netsim_peak_bytes=fns['peak_bytes'],
                    tx=fns['tx'],
                    dropped=fns['dropped'],
                    flood=fns['flood'],
                ),
                offline_comparison=dict(
                    guest_mib=off_report['host']['guest_mib'],
                    elapsed_ms=off_report['host']['elapsed_ms'],
                    worker_peak_bytes=off_report['host']['worker_peak_bytes'],
                    network_device=off_report['host']['network_device'],
                ),
                cli_mock_net_report=True,
                remaining_scopes=0,
                pending_sessions=0,
                ext2_base_unchanged=True,
            )
            (EVIDENCE / 'hardware.json').write_text(json.dumps(summary, indent=2) + '\n')
            (EVIDENCE / 'sample-report.json').write_bytes(cli_out)
            print(json.dumps(summary, indent=2))
    finally:
        lo_canary.close()
        if lan_canary:
            lan_canary.close()


if __name__ == '__main__':
    main()
