"""Offline validation, including black-box checks of execution refusal."""
import argparse
import json
from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]


def main(native: bool = False) -> None:
    subprocess.run([sys.executable, "-m", "unittest", "discover", "-s", "tests", "-v"],
                   cwd=ROOT, check=True)
    subprocess.run(['/usr/bin/python3','tools/check_vault.py'],cwd=ROOT,check=True)
    subprocess.run(['/usr/bin/python3','tools/check_apps.py'],cwd=ROOT,check=True)
    subprocess.run(['/usr/bin/python3','tools/check_gui_storage.py'],cwd=ROOT,check=True)
    subprocess.run(['/usr/bin/python3','tools/check_wine_storage.py'],cwd=ROOT,check=True)
    subprocess.run(['/usr/bin/python3','tools/check_notices.py'],cwd=ROOT,check=True)
    subprocess.run(['/usr/bin/python3','tools/check_i18n.py'],cwd=ROOT,check=True)
    for args in [
        ["cargo", "fmt", "--all", "--check"],
        ["cargo", "clippy", "--offline", "--locked", "--workspace", "--all-targets", "--", "-D", "warnings"],
        ["cargo", "test", "--offline", "--locked", "--workspace"],
        ["cargo", "build", "--offline", "--locked", "--workspace"],
    ]:
        subprocess.run(args, cwd=ROOT, check=True)
    # Rust link checker: missing targets, public docs pointing at ignored paths,
    # absolute host paths, and RTM rows without evidence links.
    subprocess.run([ROOT / "target/debug/doc-check", ROOT], cwd=ROOT, check=True)
    executable = ROOT / "target/debug/vmctl"
    for args, code, expected in [
        (["run"], 1, "Execution refused"),
        (["doctor"], 1, "Runtime: BLOCKED"),
        (["--unknown"], 2, "Unknown command"),
        (["run", "--force"], 2, "Usage:"),
        (["dev-linux", "/tmp/untrusted-image"], 2, "Usage:"),
        (["secure-analyze", "/tmp/untrusted"], 2, "Usage:"),
        (["secure-wine","/tmp/untrusted.exe"], 2, "Usage:"),
        (["secure-wow","/tmp/untrusted.exe"], 2, "Usage:"),
        (["secure-egress"], 1, ""),
        (["__secure-worker-v1","wine"], 1, "Secure path refused"),
        (["__secure-worker-v1","wow"], 1, "Secure path refused"),
        (["__secure-vault-v1"], 1, ""),
        (["__secure-gui-broker-v1"], 1, ""),
        (["__secure-wine-broker-v1"], 1, ""),
        (["__secure-wow-broker-v1"], 1, ""),
        (["secure-gui", "/tmp/untrusted"], 2, "Usage:"),
        (["secure-app", "/tmp/untrusted"], 2, "Usage:"),
        (["secure-file", "/tmp/untrusted"], 2, "Usage:"),
        (["secure-sim", "/tmp/untrusted"], 2, "Usage:"),
        (["secure-egress", "/tmp/untrusted"], 2, "Usage:"),
        (["secure-display", "/tmp/untrusted"], 2, "Usage:"),
        (["secure-analyze", "--force"], 2, "Usage:"),
        (["__secure-worker-v1", "analysis"], 1, "Secure path refused"),
        (["__secure-net-v1", "not-a-mac"], 1, ""),
        (["__secure-egress-v1", "not-a-mac"], 1, ""),
        (["__secure-manager-v1", "analysis", "../x"], 2, "Usage:"),
        (["dev-unknown"], 2, "Unknown development command"),
    ]:
        result = subprocess.run([str(executable), *args], cwd=ROOT,
                                input="", capture_output=True, text=True, timeout=10)
        if result.returncode != code or expected not in result.stdout + result.stderr:
            raise RuntimeError(f"CLI regression: {args!r}: {result!r}")
    result = subprocess.run([str(executable), "doctor", "--json"], cwd=ROOT,
                            capture_output=True, text=True, timeout=10)
    data = json.loads(result.stdout)
    if (result.returncode != 1 or data.get("schema_version") != 1
            or data.get("launch_allowed") is not False
            or data.get("kvm", {}).get("status") not in {
                "available", "unavailable", "unexpected_api", "unsupported_host"}):
        raise RuntimeError(f"CLI JSON regression: {result!r}")
    if native:
        subprocess.run(['/usr/bin/gcc','-std=c23','-Os','-Wall','-Wextra','-Werror','-Wconversion','-Wshadow','-Wformat=2','-fanalyzer','-DGUI','-DWINE','-DWOW','-c','guest/analysis/init.c','-o','/dev/null'],cwd=ROOT,check=True)
        subprocess.run(['/usr/bin/gcc','-std=c23','-Os','-Wall','-Wextra','-Werror','-Wconversion','-Wshadow','-Wformat=2','-fanalyzer','-DGUI','-DWINE','-c','guest/analysis/init.c','-o','/dev/null'],cwd=ROOT,check=True)
        subprocess.run(['/usr/bin/gcc','-std=c23','-Os','-Wall','-Wextra','-Werror','-Wconversion','-Wshadow','-Wformat=2','-fanalyzer','-DGUI','-c','guest/analysis/init.c','-o','/dev/null'],cwd=ROOT,check=True)
        for name in ('init.c','files.c'):
            subprocess.run(['/usr/bin/gcc','-std=c23','-Os','-Wall','-Wextra','-Werror',
                            '-Wconversion','-Wshadow','-Wformat=2','-fanalyzer','-c',
                            'guest/analysis/'+name,'-o','/dev/null'],cwd=ROOT,check=True)
        subprocess.run(['/usr/bin/gcc','-std=c23','-Os','-Wall','-Wextra','-Werror',
                        '-Wconversion','-Wshadow','-Wformat=2','-fanalyzer','-fPIC','-c',
                        'tools/download_guard.c','-o','/dev/null'],cwd=ROOT,check=True)
        tls = ROOT / '.cache/guest-tls-root'
        if (tls / 'usr/include/mbedtls/ssl.h').exists():
            # In-guest TLS client: syntax and static analysis against the pinned headers.
            subprocess.run(['/usr/bin/gcc','-std=c23','-Os','-Wall','-Wextra','-Werror',
                            '-Wconversion','-Wshadow','-Wformat=2','-fanalyzer','-I',
                            str(tls / 'usr/include'),'-c','guest/apps/tls-probe.c','-o',
                            '/dev/null'],cwd=ROOT,check=True)
        else:
            print('guest TLS client check skipped: run make test-guest-tls to fetch verified headers')
        subprocess.run([sys.executable, "tools/check_native.py"], cwd=ROOT, check=True)
    print("Validation passed: Python tests, Rust checks and 26 CLI refusal/schema/usage cases")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--native", action="store_true", help="also compile C23/C++23 syntax probes")
    main(parser.parse_args().native)
