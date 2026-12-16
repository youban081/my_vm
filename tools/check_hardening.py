"""Live KVM hardening verification: guest seccomp (incl. WoW64 int 0x80 kill),
Rust vault custody attestation, and multi-mode consecutive soak test."""
import json
import os
from pathlib import Path
import secrets
import signal
import struct
import subprocess
import tempfile
import time

from analysis import ROOT, Session
from apps import AppRun, install, install_path
from check_analysis import clean
from check_wine import make as make_wine64
from check_wow import extract_imports, make as make_wow32
from vault import APP, Vault
import wine_app

OUT = ROOT / 'docs/evidence/hardening'


def build_seccomp_probe_elf(root):
    """Build a harmless Linux x86-64 ELF verifying guest seccomp denies dangerous syscalls."""
    src = root / 'seccomp_probe.c'
    elf = root / 'seccomp_probe'
    src.write_text(
        '#include <errno.h>\n'
        '#include <sys/syscall.h>\n'
        '#include <unistd.h>\n'
        'static int denied(long nr, long a, long b, long c, long d, long e) {\n'
        '    errno = 0;\n'
        '    long r = syscall(nr, a, b, c, d, e);\n'
        '    return r == -1 && errno == EPERM;\n'
        '}\n'
        'int main(void) {\n'
        '    if (!denied(SYS_unshare, 0x10000000L, 0, 0, 0, 0)) return 11;\n'
        '    if (!denied(SYS_perf_event_open, 0, 0, -1, -1, 0)) return 12;\n'
        '    if (!denied(SYS_bpf, 0, 0, 0, 0, 0)) return 13;\n'
        '    if (!denied(SYS_io_uring_setup, 1, 0, 0, 0, 0)) return 14;\n'
        '    if (!denied(SYS_userfaultfd, 0, 0, 0, 0, 0)) return 15;\n'
        '    if (!denied(SYS_ptrace, 16, 1, 0, 0, 0)) return 16;\n'
        '    return 0;\n'
        '}\n'
    )
    subprocess.run(
        ['gcc', '-Os', '-s', '-Wall', '-Wextra', '-Werror', str(src), '-o', str(elf)],
        check=True,
    )
    elf.chmod(0o600)
    return elf.read_bytes()


def build_wow32_int80_probe(root):
    """Build a harmless 32-bit PE32 EXE that attempts legacy Linux int 0x80 (SYS_getpid).
    Guest seccomp-BPF must kill AUDIT_ARCH_I386 immediately instead of returning a Linux PID."""
    imports = extract_imports(root)
    src = root / 'int80_probe.c'
    obj = root / 'int80_probe.o'
    exe = root / 'int80_probe.exe'
    src.write_text(
        'extern void __attribute__((stdcall)) ExitProcess(unsigned);\n'
        'void entry(void) {\n'
        '    unsigned ret = 0;\n'
        '    __asm__ volatile("int $0x80" : "=a"(ret) : "a"(20U) : "memory");\n'
        '    ExitProcess(ret ? 0U : 77U);\n'
        '}\n'
    )
    subprocess.run(
        ['gcc', '-m32', '-fleading-underscore', '-Os', '-ffreestanding', '-fno-stack-protector',
         '-fno-ident', '-fcf-protection=none', '-fno-pic', '-Wall', '-Wextra', '-Werror',
         '-c', str(src), '-o', str(obj)],
        check=True,
    )
    subprocess.run(
        ['ld', '-mi386pe', '-s', '--no-insert-timestamp', '--subsystem', 'windows',
         '--image-base', '0x400000', '-e', '_entry', str(obj), imports[0], '-o', str(exe)],
        check=True,
    )
    exe.chmod(0o600)
    return exe


def run_gui_app(v, name, *, timeout=75, click_x=None, click_y=None):
    clean()
    app = AppRun(v, name)
    clicked = False
    while app.session.process.poll() is None:
        frame = app.session.frame()
        if frame:
            if click_x is not None and not clicked and 3 <= len(set(frame)) <= 15 and frame[click_y * 480 + (click_x - 15)] != 0:
                clicked = True
                app.session.send((1 | (click_x << 8) | (click_y << 17)).to_bytes(4, 'little'))
            else:
                app.session.send(bytes(4))
        if time.monotonic() - app.session.started > timeout:
            app.session.stop()
        time.sleep(0.004)
    res = app.finish(v)
    res.pop('output', None)
    clean()
    return res


def main():
    if not __debug__:
        raise RuntimeError('assertions required')
    OUT.mkdir(parents=True, exist_ok=True)
    routes = Path('/proc/net/route').read_bytes()
    dns = Path('/etc/resolv.conf').read_bytes()
    report = {}

    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)

        # 1. Guest seccomp-BPF active denial inside mock-net (CONFIG_SECCOMP_FILTER=y) kernel.
        clean()
        probe_elf = build_seccomp_probe_elf(root)
        r_sec = Session(data=probe_elf, mock_net=True).finish()
        assert r_sec['status'] == 'complete' and r_sec['guest']['exit_code'] == 0, r_sec
        report['guest_seccomp_linux_denied_6_syscalls'] = {
            'exit_code': r_sec['guest']['exit_code'],
            'worker_peak_bytes': r_sec['host']['worker_peak_bytes'],
        }
        clean()

        # 2. Rust vault custody attestation (Seccomp=2, NoNewPrivs=1, VmLck>0, zero Python keys).
        pw = secrets.token_urlsafe(24)
        v = Vault(root / 'vault')
        v.unlock(pw, create=True)
        v.save_note('attest.txt', 'rust-custody-verified')
        pid = v.custody.pid
        status = Path(f'/proc/{pid}/status').read_text()
        vmlck = next(int(l.split()[1]) for l in status.splitlines() if l.startswith('VmLck:'))
        assert 'Seccomp:\t2\n' in status and 'NoNewPrivs:\t1\n' in status and vmlck > 0
        assert v.key is True and all(rec[1] is None for rec in v.items.values())
        report['vault_custody'] = {
            'seccomp': 2,
            'no_new_privs': 1,
            'vm_lock_kib': vmlck,
            'python_holds_zero_item_keys': True,
        }

        # 3. WoW64 guest seccomp MUST kill legacy 32-bit Linux int 0x80 inside 32-bit PE32!
        int80_exe = build_wow32_int80_probe(root)
        install_path(v, int80_exe)
        assert v.get_app(int80_exe.name).startswith(b'WIN2')
        r_int80 = run_gui_app(v, int80_exe.name)
        # wine.h maps abnormal termination to 125. An unrelated app failure
        # (including the fixture's own exit 77) is not a passing result.
        assert r_int80['wow'] and not r_int80['success'], r_int80
        assert (r_int80['exit_code'], r_int80['signal']) in (
            (125, None), (None, signal.SIGSYS)
        ), r_int80
        report['wow64_int80_blocked'] = {
            'success': r_int80['success'],
            'exit_code': r_int80['exit_code'],
            'signal': r_int80['signal'],
            'worker_peak_bytes': r_int80['peak'],
        }
        print('seccomp & int80 proofs passed:', report, flush=True)

        # 4. Multi-mode consecutive soak test (2 full rounds x 4 distinct profiles = 8 sequential VMs).
        wine64_exe = make_wine64(root)
        install_path(v, wine64_exe)
        wow32_dir = root / 'wow32'
        wow32_dir.mkdir()
        wow32_files = make_wow32(wow32_dir)
        wow32_files[2].write_bytes(struct.pack('<I', 326539))
        wine_app.install_files(v, wow32_files, wow=True)
        install(v, 'gui-echo', b'#!/bin/sh\necho ok > "$HOME/ok.txt"\n', gui=True)

        soak = []
        for cycle in range(2):
            # Linux CLI (18 MiB)
            clean()
            cli = Session(data=b'#!/bin/sh\nexit 0\n').finish()
            assert cli['status'] == 'complete' and cli['guest']['exit_code'] == 0, cli
            assert cli['host']['worker_peak_bytes'] <= 128 * 1024**2
            soak.append({'cycle': cycle, 'mode': 'linux-cli', 'peak': cli['host']['worker_peak_bytes']})

            # Linux X11 GUI (64 MiB)
            g_res = run_gui_app(v, 'gui-echo')
            assert g_res['success'] and g_res['peak'] <= 128 * 1024**2, g_res
            soak.append({'cycle': cycle, 'mode': 'linux-gui', 'peak': g_res['peak']})

            # Small x64 Wine (168 MiB, WIN1, wow=False)
            revision = v.items[APP + wine64_exe.name][0]
            w_res = run_gui_app(v, wine64_exe.name, click_x=238, click_y=180)
            assert not w_res['wow'] and w_res['peak'] <= wine_app.LIMIT, w_res
            if cycle == 0:
                assert w_res['success'], w_res
            else:
                # Second run of installer on already-installed prefix returns exit 16 (expected rollback), still 168 MiB!
                assert not w_res['success'] and w_res['exit_code'] == 16, w_res
                assert v.items[APP + wine64_exe.name][0] == revision
            soak.append({'cycle': cycle, 'mode': 'wine-168m', 'peak': w_res['peak'],
                         'wow': w_res['wow'], 'exit_code': w_res['exit_code']})

            # 32-bit WoW64 (384 MiB, WIN2, wow=True)
            wow_res = run_gui_app(v, wow32_files[0].name)
            assert wow_res['success'] and wow_res['wow'] and wow_res['peak'] <= wine_app.WOW_LIMIT, wow_res
            soak.append({'cycle': cycle, 'mode': 'wow-384m', 'peak': wow_res['peak'], 'wow': wow_res['wow']})
            print(f'soak cycle {cycle} ok', flush=True)

        v.lock()
        assert not Path(f'/proc/{pid}').exists()
        report['soak_runs'] = soak

    clean()
    assert routes == Path('/proc/net/route').read_bytes() and dns == Path('/etc/resolv.conf').read_bytes()
    scopes = subprocess.check_output(
        ['/usr/bin/systemctl', '--user', 'list-units', '--plain', '--no-legend', '--all', 'vm-*'],
        timeout=5,
    ).decode().strip()
    assert not scopes, scopes
    report['host_route_dns_unchanged'] = True
    report['remaining_scopes'] = 0
    (OUT / 'hardware.json').write_text(json.dumps(report, indent=2) + '\n')
    print('HARDENING & SOAK SUITE PASSED', flush=True)


if __name__ == '__main__':
    main()
