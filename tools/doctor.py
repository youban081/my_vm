"""Read-only development inventory; never approves execution or changes the OS."""
import argparse
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import platform
import shutil
import subprocess
import sys
import tomllib

ROOT = Path(__file__).resolve().parents[1]
READ_LIMIT = 1024 * 1024


def read_observation(path: Path) -> dict:
    try:
        with path.open("r", encoding="utf-8") as stream:
            content = stream.read(READ_LIMIT + 1)
        if len(content) > READ_LIMIT:
            return {"status": "error", "reason": "size_limit"}
        return {"status": "observed", "value": content.strip()}
    except FileNotFoundError:
        return {"status": "missing"}
    except PermissionError:
        return {"status": "permission_denied"}
    except (OSError, UnicodeError) as error:
        return {"status": "error", "reason": type(error).__name__}


def parse_fields(text: str) -> dict:
    return {key.strip(): value.strip() for line in text.splitlines()
            if ":" in line for key, value in [line.split(":", 1)]}


def parse_memory_mib(text: str) -> int | None:
    value = parse_fields(text).get("MemTotal", "").split()
    if len(value) != 2 or value[1] != "kB":
        return None
    try:
        return int(value[0]) // 1024 if int(value[0]) > 0 else None
    except ValueError:
        return None


def kvm_observation() -> dict:
    executable = ROOT / "target/debug/vmctl"
    if not executable.is_file():
        return {"status": "not_built"}
    try:
        result = subprocess.run([str(executable), "doctor", "--json"], cwd=ROOT,
                                capture_output=True, text=True, timeout=10)
        if result.returncode != 1 or len(result.stdout) > 4096:
            return {"status": "error", "reason": "invalid_probe_result"}
        data = json.loads(result.stdout)
        if (type(data.get("schema_version")) is not int or data["schema_version"] != 1
                or data.get("launch_allowed") is not False):
            return {"status": "error", "reason": "invalid_probe_schema"}
        kvm = data["kvm"]
        if not isinstance(kvm, dict) or kvm.get("status") not in {
            "available", "unavailable", "unexpected_api", "unsupported_host",
        }:
            return {"status": "error", "reason": "invalid_kvm_schema"}
        if kvm["status"] == "available" and type(kvm.get("api_version")) is not int:
            return {"status": "error", "reason": "invalid_api_version"}
        return kvm
    except (OSError, subprocess.TimeoutExpired, ValueError, KeyError, TypeError, AttributeError) as error:
        return {"status": "error", "reason": type(error).__name__}


def tool_observations() -> dict:
    tools = {}
    for name in ("rustc", "cargo", "uv", "cmake", "cc", "c++"):
        local = ROOT / ".tools/bin/uv"
        executable = str(local) if name == "uv" and local.is_file() else shutil.which(name)
        if not executable:
            tools[name] = {"status": "missing"}
            continue
        try:
            result = subprocess.run([executable, "--version"], cwd=ROOT,
                                    capture_output=True, text=True, timeout=10)
            lines = result.stdout.splitlines()
            tools[name] = {"status": "observed" if result.returncode == 0 and lines else "error",
                           "version": lines[0] if lines else None}
        except (OSError, subprocess.TimeoutExpired) as error:
            tools[name] = {"status": "error", "reason": type(error).__name__}
    return tools


def assess_development(data: dict, baseline: dict) -> dict:
    """Missing or malformed evidence blocks hardware-development prerequisites."""
    host = baseline["host"]
    checks = {
        "os": data.get("os", {}).get("ID") == host["os_id"]
              and data.get("os", {}).get("VERSION_ID") == host["version_id"],
        "architecture": data.get("architecture") == host["architecture"],
        "non_root": type(data.get("effective_uid")) is int and data["effective_uid"] > 0,
        "kvm_api": data.get("kvm", {}).get("status") == "available"
                   and type(data["kvm"].get("api_version")) is int
                   and data["kvm"]["api_version"] == host["kvm_api_version"],
    }
    for name, minimum in {
        "memory_mib": host["minimum_memory_mib"],
        "disk_free_bytes": host["minimum_disk_free_gib"] * 1024**3,
        "logical_cpus": host["minimum_logical_cpus"],
    }.items():
        value = data.get(name)
        checks[name] = type(value) is int and value >= minimum
    for name, version in baseline["tools"].items():
        if name == "python":
            checks["tool_python"] = data.get("python") == version
        else:
            tool = data.get("tools", {}).get(name, {})
            parts = (tool.get("version") or "").split()
            checks[f"tool_{name}"] = (tool.get("status") == "observed"
                                      and len(parts) >= 2 and parts[1] == version)
    blocked = [name for name, passed in checks.items() if not passed]
    return {"status": "blocked" if blocked else "passed", "checks": checks,
            "blockers": blocked,
            "scope": "hardware and build prerequisites only; not isolation or launch approval"}


def inventory(label: str = "current-process") -> dict:
    cpu = read_observation(Path("/proc/cpuinfo"))
    memory = read_observation(Path("/proc/meminfo"))
    status = read_observation(Path("/proc/self/status"))
    fields = parse_fields(status.get("value", ""))
    cpu_fields = parse_fields(cpu.get("value", ""))
    try:
        os_release = platform.freedesktop_os_release()
        os_info = {key: os_release.get(key) for key in ("ID", "VERSION_ID", "PRETTY_NAME")}
    except OSError:
        os_info = {}
    security_paths = {
        "cgroup_v2_controllers": "/sys/fs/cgroup/cgroup.controllers",
        "process_cgroup": "/proc/self/cgroup",
        "apparmor_enabled": "/sys/module/apparmor/parameters/enabled",
        "process_lsm_label": "/proc/self/attr/current",
        "unprivileged_userns_setting": "/proc/sys/kernel/unprivileged_userns_clone",
        "core_pattern": "/proc/sys/kernel/core_pattern",
        "suid_dumpable": "/proc/sys/fs/suid_dumpable",
    }
    try:
        disk_free = shutil.disk_usage(ROOT).free
    except OSError:
        disk_free = None
    data = {
        "schema_version": 2,
        "observed_at": datetime.now(timezone.utc).isoformat(),
        "operator_label": label,
        "scope": "current process view; operator label is descriptive, not an attestation",
        "os": os_info, "kernel": platform.release(),
        "architecture": platform.machine(), "effective_uid": os.geteuid(),
        "logical_cpus": os.cpu_count(), "python": platform.python_version(),
        "cpu": {key: cpu_fields.get(key) for key in ("vendor_id", "model name", "microcode")},
        "virtualization_flag_observed": bool({"vmx", "svm"} & set(cpu.get("value", "").split()))
                                       if cpu["status"] == "observed" else None,
        "memory_mib": parse_memory_mib(memory.get("value", "")),
        "disk_free_bytes": disk_free, "kvm_path_exists": Path("/dev/kvm").exists(),
        "kvm": kvm_observation(), "tools": tool_observations(),
        "security_observations": {name: read_observation(Path(path))
                                  for name, path in security_paths.items()},
        "process_security": {
            "status": status["status"],
            "fields": {key: fields.get(key) for key in ("NoNewPrivs", "Seccomp", "CapEff")},
            "project_worker_isolation_verified": False,
        },
        "launch_allowed": False,
        "launch_scope": "analysis_sessions",
        "blockers": ["general analysis and production security validation are incomplete; experimental one-file sessions support a limited Ubuntu userspace only"],
    }
    with (ROOT / "config/development.toml").open("rb") as stream:
        baseline = tomllib.load(stream)
    data["development_prerequisites"] = assess_development(data, baseline)
    return data


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--label", default="current-process", help="descriptive execution context label")
    args = parser.parse_args()
    print(json.dumps(inventory(args.label), indent=2, ensure_ascii=True))
    sys.exit(1)  # Never interpret environment observations as launch approval.
