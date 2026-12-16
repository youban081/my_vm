"""Live KVM isolation checks for host identity, CPUID, procfs, env, and app separation.

Never logs or persists raw host identifiers, machine-ids, or hostnames in evidence files.
"""
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import socket
import struct
import subprocess
import tempfile

import apps
from analysis import ROOT, VM, Session
from check_analysis import clean, state
from prepare_ext2 import EXPECTED
from vault import Vault

EVIDENCE = ROOT / 'docs/evidence/isolation'

APP_PROBE_C = r'''
#define _GNU_SOURCE
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/random.h>
#include <sys/socket.h>
#include <unistd.h>

extern char **environ;

static void read_line(const char *path, char *buf, size_t cap) {
    buf[0] = '\0';
    int fd = open(path, O_RDONLY);
    if (fd < 0) return;
    ssize_t n = read(fd, buf, cap - 1);
    close(fd);
    if (n > 0) {
        buf[n] = '\0';
        char *nl = strchr(buf, '\n');
        if (nl) *nl = '\0';
    }
}

int main(void) {
    char host[64] = {0}, dom[64] = {0}, mid[64] = {0}, hosts[96] = {0};
    if (gethostname(host, sizeof host - 1) != 0) host[0] = '\0';
    if (getdomainname(dom, sizeof dom - 1) != 0) dom[0] = '\0';
    read_line("/etc/machine-id", mid, sizeof mid);
    read_line("/etc/hosts", hosts, sizeof hosts);
    unsigned char rnd[16] = {0};
    ssize_t rn = getrandom(rnd, sizeof rnd, 0);
    char rand_hex[33] = {0};
    if (rn == 16) {
        static const char hx[] = "0123456789abcdef";
        for (int i = 0; i < 16; ++i) {
            rand_hex[i * 2] = hx[rnd[i] >> 4];
            rand_hex[i * 2 + 1] = hx[rnd[i] & 0xf];
        }
    }

    char cpu_model[128] = {0};
    int cpu_count = 0;
    FILE *cpu = fopen("/proc/cpuinfo", "r");
    if (cpu) {
        char line[256];
        while (fgets(line, sizeof line, cpu)) {
            if (!strncmp(line, "processor\t:", 11)) cpu_count++;
            if (!cpu_model[0] && !strncmp(line, "model name\t: ", 13)) {
                char *nl = strchr(line + 13, '\n');
                if (nl) *nl = '\0';
                snprintf(cpu_model, sizeof cpu_model, "%.127s", line + 13);
            }
        }
        fclose(cpu);
    }

    int proc1_hidden = (access("/proc/1/status", F_OK) == -1 && errno == ENOENT);
    int mid_ro = (access("/etc/machine-id", W_OK) == -1);
    int host_ro = (access("/etc/hostname", W_OK) == -1);
    int no_vda = (access("/dev/vda", F_OK) == -1);
    int no_ext_dev = (access("/dev/dri", F_OK) == -1 && access("/dev/snd", F_OK) == -1 &&
                      access("/dev/bus", F_OK) == -1 && access("/dev/video0", F_OK) == -1 &&
                      access("/dev/hidraw0", F_OK) == -1 && access("/sys/bus/usb", F_OK) == -1 &&
                      access("/sys/bus/pci", F_OK) == -1);
    int no_proc_net = (access("/proc/net/dev", F_OK) == -1);
    int no_proc_sys = (access("/proc/sys", F_OK) == -1);
    int no_dmi = (access("/sys/class/dmi", F_OK) == -1);
    int s4 = socket(AF_INET, SOCK_STREAM, 0);
    int e4 = (s4 == -1) ? errno : 0;
    if (s4 >= 0) close(s4);
    int s6 = socket(AF_INET6, SOCK_STREAM, 0);
    int e6 = (s6 == -1) ? errno : 0;
    if (s6 >= 0) close(s6);

    char line[128] = {0};
    if (fgets(line, sizeof line, stdin)) {
        char *nl = strchr(line, '\n');
        if (nl) *nl = '\0';
        if (line[0]) {
            FILE *f = fopen("/home/app/secret.txt", "w");
            if (!f) return 21;
            fputs(line, f);
            fclose(f);
        }
    }

    char secret[128] = {0};
    read_line("/home/app/secret.txt", secret, sizeof secret);

    printf("host=%s\n", host);
    printf("domain=%s\n", dom);
    printf("mid=%s\n", mid);
    printf("hosts=%s\n", hosts);
    printf("rand=%s\n", rand_hex);
    printf("cpu=%s\n", cpu_model);
    printf("cpus=%d\n", cpu_count);
    printf("proc1_hidden=%d\n", proc1_hidden);
    printf("mid_ro=%d\n", mid_ro);
    printf("host_ro=%d\n", host_ro);
    printf("no_vda=%d\n", no_vda);
    printf("no_ext_dev=%d\n", no_ext_dev);
    printf("no_proc_net=%d\n", no_proc_net);
    printf("no_proc_sys=%d\n", no_proc_sys);
    printf("no_dmi=%d\n", no_dmi);
    printf("sock_v4_errno=%d\n", e4);
    printf("sock_v6_errno=%d\n", e6);
    printf("secret=%s\n", secret);
    for (char **e = environ; e && *e; ++e) {
        printf("env=%s\n", *e);
    }
    return 0;
}
'''


def host_info():
    mid = ''
    for p in ('/etc/machine-id', '/var/lib/dbus/machine-id'):
        try:
            mid = Path(p).read_text().strip().lower()
            if mid:
                break
        except OSError:
            pass
    host = socket.gethostname().strip().lower()
    cpu = ''
    for line in Path('/proc/cpuinfo').read_text().splitlines():
        if line.startswith('model name'):
            cpu = line.split(':', 1)[1].strip()
            break
    return mid, host, cpu


def parse_kv(output):
    out, envs = {}, []
    for line in output.splitlines():
        k, _, v = line.partition('=')
        if k == 'env':
            envs.append(v)
        else:
            out[k] = v
    out['env'] = sorted(envs)
    return out


def c_escape(text):
    return ''.join(f'\\x{b:02x}' for b in text.encode('utf-8'))


def build_file_checker(dest, host_mid, host_name, host_cpu, canary_path, app_mid):
    source = f'''
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/random.h>
#include <sys/socket.h>
#include <unistd.h>

extern char **environ;

static int is_hex(const char *s, size_t n) {{
    for (size_t i = 0; i < n; ++i) {{
        char c = s[i];
        if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) return 0;
    }}
    return 1;
}}

static int read_str(const char *path, char *buf, size_t cap) {{
    int fd = open(path, O_RDONLY);
    if (fd < 0) return -1;
    ssize_t n = read(fd, buf, cap - 1);
    close(fd);
    if (n < 0) return -1;
    buf[n] = '\\0';
    return (int)n;
}}

int main(void) {{
    char host[64] = {{0}}, mid[64] = {{0}}, cpu[4096] = {{0}};
    if (gethostname(host, sizeof host - 1) != 0) return 10;
    if (strlen(host) != 19 || strncmp(host, "vm-", 3) != 0 || !is_hex(host + 3, 16)) return 11;
    if (strcasecmp(host, "{c_escape(host_name)}") == 0) return 12;

    if (read_str("/etc/machine-id", mid, sizeof mid) != 33) return 13;
    if (mid[32] != '\\n' || !is_hex(mid, 32)) return 14;
    mid[32] = '\\0';
    if (strcasecmp(mid, "{c_escape(host_mid)}") == 0) return 15;
    if (strcasecmp(mid, "{c_escape(app_mid)}") == 0) return 16;

    if (access("/etc/machine-id", W_OK) == 0 || access("/etc/hostname", W_OK) == 0) return 17;
    if (access("/proc/1/status", F_OK) == 0) return 18;
    if (access("/dev/vda", F_OK) == 0 || access("/proc/net/dev", F_OK) == 0) return 19;
    if (access("/home/app", F_OK) == 0 || access("{c_escape(canary_path)}", F_OK) == 0) return 20;

    if (read_str("/proc/cpuinfo", cpu, sizeof cpu) <= 0) return 21;
    if (!strstr(cpu, "model name\\t: my_vm Virtual CPU\\n")) return 22;
    if ("{c_escape(host_cpu)}"[0] && strstr(cpu, "{c_escape(host_cpu)}")) return 23;

    int s4 = socket(AF_INET, SOCK_STREAM, 0);
    if (s4 != -1 || (errno != ENOSYS && errno != EAFNOSUPPORT)) return 24;
    int s6 = socket(AF_INET6, SOCK_STREAM, 0);
    if (s6 != -1 || (errno != ENOSYS && errno != EAFNOSUPPORT)) return 25;

    int seen_path = 0, seen_home = 0, seen_lang = 0, seen_tz = 0, total = 0;
    for (char **e = environ; e && *e; ++e) {{
        total++;
        if (!strcmp(*e, "PATH=/usr/bin")) seen_path = 1;
        else if (!strcmp(*e, "HOME=/tmp")) seen_home = 1;
        else if (!strcmp(*e, "LANG=C")) seen_lang = 1;
        else if (!strcmp(*e, "TZ=UTC")) seen_tz = 1;
        else return 26;
    }}
    if (total != 4 || !seen_path || !seen_home || !seen_lang || !seen_tz) return 27;
    return 0;
}}
'''
    subprocess.run(['/usr/bin/gcc', '-Os', '-s', '-x', 'c', '-o', str(dest), '-'],
                   input=source.encode(), check=True)
    dest.chmod(0o600)


def main():
    if not __debug__:
        raise RuntimeError('enable assertions')
    EVIDENCE.mkdir(parents=True, exist_ok=True)
    clean()
    base = state / 'linux-ext2-v1.img'
    assert hashlib.sha256(base.read_bytes()).hexdigest() == EXPECTED

    host_mid, host_name, host_cpu = host_info()
    assert host_mid and host_name and host_cpu

    # Inject synthetic host environment variables to prove zero leakage into launcher/worker/guest.
    canary_env = {
        'MY_VM_CANARY_TOKEN': 'SYNTHETIC-HOST-SECRET-' + secrets.token_hex(8),
        'HTTP_PROXY': 'http://127.0.0.1:3128',
        'HTTPS_PROXY': 'http://127.0.0.1:3128',
        'SSH_AUTH_SOCK': '/tmp/synthetic-ssh-agent.sock',
        'TZ': 'Asia/Seoul',
    }
    saved_env = {k: os.environ.get(k) for k in canary_env}
    os.environ.update(canary_env)

    try:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            canary_file = root / 'host-canary-secret.txt'
            canary_file.write_text('SYNTHETIC_HOST_CANARY\n')

            app_bin = root / 'app-probe'
            subprocess.run(['/usr/bin/gcc', '-Os', '-s', '-x', 'c', '-o', str(app_bin), '-'],
                           input=APP_PROBE_C.encode(), check=True)
            app_bin.chmod(0o600)
            app_bytes = app_bin.read_bytes()

            vault = Vault(root / 'folder')
            pw = secrets.token_urlsafe(24)
            vault.unlock(pw, create=True)
            for name in ('app_a', 'app_b', 'app_c'):
                apps.install(vault, name, app_bytes)

            def verify_app_output(name, stdin=''):
                run = apps.AppRun(vault, name, stdin)
                res = run.finish(vault)
                assert res['success'] and res['exit_code'] == 0, (name, res)
                clean()
                assert hashlib.sha256(base.read_bytes()).hexdigest() == EXPECTED
                kv = parse_kv(res['output'])
                assert re.fullmatch(r'vm-[0-9a-f]{16}', kv['host']), kv
                assert re.fullmatch(r'[0-9a-f]{32}', kv['mid']), kv
                assert kv['host'] != host_name and kv['mid'] != host_mid
                assert kv['domain'] in ('', '(none)'), kv['domain']
                assert kv['hosts'] == f"127.0.0.1 localhost {kv['host']}", kv['hosts']
                assert kv['cpu'] == 'my_vm Virtual CPU', kv['cpu']
                assert host_cpu not in res['output']
                assert kv['cpus'] == '1', kv['cpus']
                assert kv['proc1_hidden'] == '1'
                assert kv['mid_ro'] == '1' and kv['host_ro'] == '1'
                assert kv['no_vda'] == '1' and kv['no_ext_dev'] == '1' and kv['no_proc_net'] == '1'
                assert kv['no_proc_sys'] == '1' and kv['no_dmi'] == '1'
                assert re.fullmatch(r'[0-9a-f]{32}', kv['rand']), kv['rand']
                assert int(kv['sock_v4_errno']) in (38, 97)
                assert int(kv['sock_v6_errno']) in (38, 97)
                assert kv['env'] == ['HOME=/home/app', 'LANG=C', 'PATH=/usr/bin', 'TZ=UTC'], kv['env']
                for v in canary_env.values():
                    assert v not in res['output']
                return kv, res

            # 1. App A initial run + persist secret
            a1, r_a1 = verify_app_output('app_a', 'app-a-only-secret\n')
            assert a1['secret'] == 'app-a-only-secret'

            # 2. Lock and reopen vault -> App A keeps exact same machine-id & hostname, fresh entropy
            vault.lock()
            vault.unlock(pw)
            a2, r_a2 = verify_app_output('app_a')
            assert a2['mid'] == a1['mid'] and a2['host'] == a1['host']
            assert a2['rand'] != a1['rand']
            assert a2['secret'] == 'app-a-only-secret'

            # 3. App B has distinct identity and cannot see App A's home data
            b1, r_b1 = verify_app_output('app_b')
            assert b1['mid'] != a1['mid'] and b1['host'] != a1['host']
            assert b1['secret'] == ''

            # 4. App C (cloned install of same binary) gets distinct identity
            c1, r_c1 = verify_app_output('app_c')
            assert c1['mid'] not in (a1['mid'], b1['mid'])
            assert c1['host'] not in (a1['host'], b1['host'])
            vault.lock()

            # 5. Disposable file analysis mode: 3 live runs, zero host/app leaks
            file_bin = root / 'file-checker'
            build_file_checker(file_bin, host_mid, host_name, host_cpu, str(canary_file), a1['mid'])
            file_bytes = file_bin.read_bytes()
            file_runs = []
            for i in range(3):
                report = Session(data=file_bytes).finish()
                assert report['status'] == 'complete', report
                assert report['guest']['exit_code'] == 0, report
                assert report['host']['disposal'] == 'confirmed'
                assert report['host']['isolation'] == {
                    'identity_isolated': True,
                    'cpuid_sanitized': True,
                    'worker_netns_verified': True,
                    'external_devices_blocked': True,
                }
                clean()
                assert hashlib.sha256(base.read_bytes()).hexdigest() == EXPECTED
                file_runs.append(dict(
                    run=i + 1,
                    elapsed_ms=report['host']['elapsed_ms'],
                    worker_peak_bytes=report['host']['worker_peak_bytes'],
                    exit_code=0,
                    disposal='confirmed',
                ))

            # 6. Negative fail-closed tests: host machine-id collision, zero identity, legacy APP1
            host_mid_bytes = bytes.fromhex(host_mid)
            bad_packets = [
                ('host_machine_id_collision', apps.APP2.pack(b'APP2', host_mid_bytes + secrets.token_bytes(8), 0)),
                ('zero_identity', apps.APP2.pack(b'APP2', bytes(24), 0)),
                ('legacy_app1_rejected', struct.pack('<4sI', b'APP1', 0)),
            ]
            rejected = []
            for label, pkt in bad_packets:
                s1, s2 = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
                with s1, s2:
                    s1.send(b'#!/bin/sh\nexit 0\n')
                    s1.send(pkt)
                    raw = subprocess.run([VM, 'secure-app'], stdin=s2, capture_output=True, timeout=10)
                    assert raw.returncode != 0 and not raw.stdout and b'A4_VALID' not in raw.stderr, (label, raw)
                clean()
                rejected.append(label)

            summary = dict(
                app_mode=dict(
                    runs=[
                        dict(case='app_a_first', elapsed_ms=r_a1['elapsed_ms'], worker_peak_bytes=r_a1['peak']),
                        dict(case='app_a_after_relock', elapsed_ms=r_a2['elapsed_ms'], worker_peak_bytes=r_a2['peak']),
                        dict(case='app_b_isolated', elapsed_ms=r_b1['elapsed_ms'], worker_peak_bytes=r_b1['peak']),
                        dict(case='app_c_clone_new_id', elapsed_ms=r_c1['elapsed_ms'], worker_peak_bytes=r_c1['peak']),
                    ],
                    host_value_leaks=0,
                    cross_app_data_leaks=0,
                    app_profile_persisted_across_relock=True,
                    distinct_identities_across_apps_and_clones=True,
                    fresh_csprng_entropy_per_boot=True,
                    virtual_cpu_brand='my_vm Virtual CPU',
                    vcpus_observed=1,
                    proc1_hidden_hidepid2=True,
                    proc_sys_and_dmi_absent=True,
                    external_devices_blocked=True,
                    netns_and_guest_network_absent=True,
                    worker_env_and_guest_env_clean=True,
                ),
                file_mode=dict(
                    runs=file_runs,
                    host_value_leaks=0,
                    app_identity_leaks=0,
                    proc1_hidden_hidepid2=True,
                    virtual_cpu_brand_verified=True,
                ),
                fail_closed_rejections=rejected,
                remaining_scopes=0,
                pending_sessions=0,
                ext2_base_unchanged=True,
            )
            (EVIDENCE / 'hardware.json').write_text(json.dumps(summary, indent=2) + '\n')
            print(json.dumps(summary, indent=2))
    finally:
        for k, v in saved_env.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v


if __name__ == '__main__':
    main()
