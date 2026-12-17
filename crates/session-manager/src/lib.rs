//! Controller and independent watchdog for fixed harmless KVM fixtures.
#![cfg(all(target_os = "linux", target_arch = "x86_64"))]
use host_security::{
    self as security, CONTROLLER_MEMORY, Result, WORKER_MEMORY, WOW_CONTROLLER_MEMORY,
    WOW_WORKER_MEMORY,
};
mod disk;
mod display;
mod download_profile;
pub use download_profile::check_download_profile;
// Retain historical firewall tests. No gateway or tunnel receiver in production.
#[cfg(test)]
#[allow(dead_code)]
mod egress;
mod events;
mod intake;
mod netsim;

use events::broker;
pub use events::{BrokerMode, broker_main};
pub use netsim::netsim_main;
pub use session_store::vault_custody::custody_main;
use session_store::{BLOCK_SIZE, SessionRoot};
use std::fs;
use std::io::{Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{FileExt, MetadataExt};
use std::path::{Path, PathBuf};
use std::process::{Command, ExitStatus, Stdio};
use std::thread::sleep;
use std::time::{Duration, Instant};

const ROOT: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../.state/stage3");
const FIXTURES: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../guest/minimal-linux/artifacts"
);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Case {
    Linux,
    Analysis,
    MockNet,
    Download,
    Gui,
    Wine,
    Wow,
    Hello,
    HungWorker,
    FrozenWorker,
    WatchdogDies,
    WatchdogStops,
    ManagerCrash,
    MemoryLimit,
}
impl Case {
    pub fn name(self) -> &'static str {
        match self {
            Self::Linux => "linux",
            Self::Analysis => "analysis",
            Self::MockNet => "sim",
            Self::Download => "download",
            Self::Gui => "gui",
            Self::Wine => "wine",
            Self::Wow => "wow",
            Self::Hello => "hello",
            Self::HungWorker => "hung-worker",
            Self::FrozenWorker => "frozen-worker",
            Self::WatchdogDies => "watchdog-dies",
            Self::WatchdogStops => "watchdog-stops",
            Self::ManagerCrash => "manager-crash",
            Self::MemoryLimit => "memory-limit",
        }
    }
    pub fn parse(s: &str) -> Result<Self> {
        match s {
            "linux" => Ok(Self::Linux),
            "analysis" | "display" | "file" | "app" => Ok(Self::Analysis),
            "sim" | "fetch-sim" => Ok(Self::MockNet),
            "fetch-vpn" | "fetch-url" => Ok(Self::Download),
            "gui" => Ok(Self::Gui),
            "wine" => Ok(Self::Wine),
            "wow" => Ok(Self::Wow),
            "egress" => Err("internet egress disabled".into()),
            "hello" => Ok(Self::Hello),
            "hung-worker" => Ok(Self::HungWorker),
            "frozen-worker" => Ok(Self::FrozenWorker),
            "watchdog-dies" => Ok(Self::WatchdogDies),
            "watchdog-stops" => Ok(Self::WatchdogStops),
            "manager-crash" => Ok(Self::ManagerCrash),
            "memory-limit" => Ok(Self::MemoryLimit),
            _ => Err("unknown secure fixture".into()),
        }
    }
    fn is_analysis(self) -> bool {
        matches!(
            self,
            Self::Analysis | Self::MockNet | Self::Download | Self::Gui | Self::Wine | Self::Wow
        )
    }
    fn worker_name(self) -> &'static str {
        match self {
            Self::Linux => "linux",
            Self::Analysis => "analysis",
            Self::MockNet => "sim",
            Self::Download => "download",
            Self::Gui => "gui",
            Self::Wine => "wine",
            Self::Wow => "wow",
            Self::Hello => "hello",
            Self::MemoryLimit => "memory-limit",
            _ => "hang",
        }
    }
    fn memory(self) -> u64 {
        if self == Self::Wow {
            WOW_WORKER_MEMORY
        } else if self == Self::Wine {
            200 * 1024 * 1024
        } else if self == Self::MemoryLimit {
            64 * 1024 * 1024
        } else {
            WORKER_MEMORY
        }
    }
}

fn unit(prefix: &str, id: &str) -> Result<String> {
    if !security::valid_id(id) || !["control", "worker"].contains(&prefix) {
        return Err("invalid unit identity".into());
    }
    Ok(format!("vm-{prefix}-{id}.scope"))
}
fn environment(command: &mut Command) {
    // SAFETY: scalar credential query; no environment-provided bus addresses.
    let uid = unsafe { libc::geteuid() };
    command
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("LANG", "C.UTF-8")
        .env("XDG_RUNTIME_DIR", format!("/run/user/{uid}"))
        .env(
            "DBUS_SESSION_BUS_ADDRESS",
            format!("unix:path=/run/user/{uid}/bus"),
        );
}
fn trusted_tool(path: &str) -> Result<()> {
    let m = fs::metadata(path).map_err(|e| format!("required tool {path}: {e}"))?;
    if !m.is_file() || m.uid() != 0 || m.mode() & 0o022 != 0 {
        return Err("host helper must be root-owned and not group/world writable".into());
    }
    Ok(())
}
fn scope_command(name: &str, memory: u64, tasks: u64, lifetime: u32) -> Result<Command> {
    trusted_tool("/usr/bin/systemd-run")?;
    let mut command = Command::new("/usr/bin/systemd-run");
    environment(&mut command);
    command.args([
        "--user",
        "--scope",
        "--quiet",
        "--unit",
        name,
        "-p",
        &format!("MemoryMax={memory}"),
        "-p",
        "MemorySwapMax=0",
        "-p",
        &format!("TasksMax={tasks}"),
        "-p",
        "CPUQuota=100%",
        "-p",
        "OOMPolicy=kill",
        "-p",
        &format!("RuntimeMaxSec={lifetime}s"),
        "-p",
        "TimeoutStopSec=1s",
        "--",
    ]);
    Ok(command)
}

fn controller_memory(mode: &str) -> u64 {
    if mode == "wow" {
        WOW_CONTROLLER_MEMORY
    } else {
        CONTROLLER_MEMORY
    }
}

pub fn launch(mode: &str) -> Result<ExitStatus> {
    if mode != "recover" {
        Case::parse(mode)?;
    }
    let id = security::random_id()?;
    let mut command = scope_command(
        &unit("control", &id)?,
        controller_memory(mode),
        32,
        if matches!(mode, "gui" | "wine" | "wow") {
            620
        } else if mode == "display" {
            65
        } else {
            30
        },
    )?;
    command
        .arg(std::env::current_exe().map_err(|e| e.to_string())?)
        .args(["__secure-manager-v1", mode, &id]);
    security::close_extra_fds(&mut command, None);
    command.status().map_err(|e| e.to_string())
}

fn control_context(id: &str, mode: &str) -> Result<(security::ProtectedController, PathBuf)> {
    let protection = security::protect_controller_with_memory(controller_memory(mode))?;
    if protection.group().file_name().and_then(|s| s.to_str())
        != Some(unit("control", id)?.as_str())
    {
        return Err("controller scope identity mismatch".into());
    }
    let parent = protection
        .group()
        .parent()
        .ok_or("controller scope has no slice")?
        .to_owned();
    Ok((protection, parent))
}
fn group_empty(path: &Path) -> Result<bool> {
    match fs::read_to_string(path.join("cgroup.events")) {
        Ok(text) => Ok(text.lines().any(|line| line == "populated 0")),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(true),
        Err(e) => Err(format!("cannot verify cgroup release: {e}")),
    }
}
fn helper_status(arguments: &[&str]) -> Result<bool> {
    trusted_tool("/usr/bin/systemctl")?;
    let mut command = Command::new("/usr/bin/systemctl");
    environment(&mut command);
    let mut child = command
        .args(["--user"])
        .args(arguments)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| e.to_string())?;
    let start = Instant::now();
    loop {
        if let Some(status) = child.try_wait().map_err(|e| e.to_string())? {
            return Ok(status.success());
        }
        if start.elapsed() > Duration::from_secs(2) {
            let _ = child.kill();
            let _ = child.wait();
            return Err("systemd control request timed out".into());
        }
        sleep(Duration::from_millis(10));
    }
}

fn oom_observed(name: &str) -> Result<bool> {
    trusted_tool("/usr/bin/systemctl")?;
    let mut command = Command::new("/usr/bin/systemctl");
    environment(&mut command);
    let mut child = command
        .args(["--user", "show", "--property=Result", "--value", name])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| e.to_string())?;
    let mut output = child
        .stdout
        .take()
        .ok_or("missing systemd property channel")?;
    security::nonblocking(output.as_raw_fd())?;
    let mut bytes = Vec::new();
    let start = Instant::now();
    loop {
        read_bytes(&mut output, &mut bytes, 128)?;
        if let Some(status) = child.try_wait().map_err(|e| e.to_string())? {
            read_bytes(&mut output, &mut bytes, 128)?;
            return Ok(status.success() && bytes == b"oom-kill\n");
        }
        if start.elapsed() > Duration::from_millis(700) {
            let _ = child.kill();
            let _ = child.wait();
            return Err("OOM result query timed out".into());
        }
        sleep(Duration::from_millis(10));
    }
}
fn terminate_named_scope(parent: &Path, name: &str) -> Result<()> {
    let group = parent.join(name);
    if !group_empty(&group)? {
        // Prefer a direct kernel kill. DBus is only a fallback for a cgroup
        // hierarchy that does not delegate write access to cgroup.kill.
        if fs::write(group.join("cgroup.kill"), b"1").is_err() {
            helper_status(&["kill", "--kill-whom=all", "--signal=KILL", name])?;
        }
    }
    let start = Instant::now();
    while !group_empty(&group)? {
        if start.elapsed() > Duration::from_secs(2) {
            return Err("worker disposal is unconfirmed".into());
        }
        sleep(Duration::from_millis(20));
    }
    let _ = helper_status(&["reset-failed", name]);
    Ok(())
}
fn terminate_scope(parent: &Path, id: &str) -> Result<()> {
    terminate_named_scope(parent, &unit("worker", id)?)
}

fn sandbox_command(command: &mut Command, case: Case) -> Result<()> {
    trusted_tool("/usr/bin/bwrap")?;
    let executable = std::env::current_exe().map_err(|e| e.to_string())?;
    command
        .arg("/usr/bin/bwrap")
        .args([
            "--unshare-all",
            "--unshare-user",
            "--unshare-cgroup",
            "--disable-userns",
            "--assert-userns-disabled",
            "--die-with-parent",
            "--new-session",
            "--uid",
            "65534",
            "--gid",
            "65534",
            "--cap-drop",
            "ALL",
            "--hostname",
            "vm-worker",
            "--clearenv",
            "--setenv",
            "LANG",
            "C",
            "--setenv",
            "LC_ALL",
            "C",
            "--chdir",
            "/",
            "--dir",
            "/app",
            "--ro-bind",
        ])
        .arg(executable)
        .arg("/app/worker");
    command.args([
        "--dir",
        "/usr",
        "--dir",
        "/usr/lib",
        "--dir",
        "/usr/lib/x86_64-linux-gnu",
        "--symlink",
        "usr/lib",
        "/lib",
        "--dir",
        "/lib64",
    ]);
    for library in ["libc.so.6", "libgcc_s.so.1"] {
        let path = format!("/usr/lib/x86_64-linux-gnu/{library}");
        command.args(["--ro-bind", &path, &path]);
    }
    command.args([
        "--ro-bind",
        "/usr/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2",
        "/lib64/ld-linux-x86-64.so.2",
        "--proc",
        "/proc",
        "--remount-ro",
        "/proc",
        "--dev",
        "/dev",
        "--dev-bind",
        "/dev/kvm",
        "/dev/kvm",
        "--dir",
        "/fixtures",
    ]);
    let images = if case == Case::Wow {
        [
            ("vmlinuz-wow", "vmlinuz"),
            ("wow.cpio.xz", "initramfs.cpio.xz"),
        ]
    } else if case == Case::Wine {
        [
            ("vmlinuz-wine", "vmlinuz"),
            ("wine.cpio.xz", "initramfs.cpio.xz"),
        ]
    } else if case == Case::Gui {
        [
            ("vmlinuz-gui", "vmlinuz"),
            ("gui.cpio.xz", "initramfs.cpio.xz"),
        ]
    } else if case == Case::MockNet {
        [
            ("vmlinuz-net", "vmlinuz"),
            ("analysis.cpio.xz", "initramfs.cpio.xz"),
        ]
    } else if case == Case::Download {
        [
            ("vmlinuz-net", "vmlinuz"),
            ("download.cpio.xz", "initramfs.cpio.xz"),
        ]
    } else if case == Case::Analysis {
        [
            ("vmlinuz-disk", "vmlinuz"),
            ("analysis.cpio.xz", "initramfs.cpio.xz"),
        ]
    } else {
        [
            ("vmlinuz", "vmlinuz"),
            ("initramfs.cpio.gz", "initramfs.cpio.gz"),
        ]
    };
    for (source, name) in images {
        command
            .arg("--ro-bind")
            .arg(Path::new(FIXTURES).join(source))
            .arg(format!("/fixtures/{name}"));
    }
    command.args([
        "--remount-ro",
        "/",
        "--",
        "/app/worker",
        "__secure-worker-v1",
        case.worker_name(),
    ]);
    Ok(())
}

#[derive(Debug)]
struct WorkerPolicy {
    pid: u32,
    filters: u32,
}

impl WorkerPolicy {
    fn observe(pid: u32, status: &str) -> Result<Self> {
        for expected in [
            "Threads:\t1",
            "TracerPid:\t0",
            "NoNewPrivs:\t1",
            "CapInh:\t0000000000000000",
            "CapPrm:\t0000000000000000",
            "CapEff:\t0000000000000000",
            "CapBnd:\t0000000000000000",
            "CapAmb:\t0000000000000000",
        ] {
            if !status.lines().any(|line| line == expected) {
                return Err(format!("worker OS attestation missing: {expected}"));
            }
        }
        let field = |key: &str| -> Result<u32> {
            let mut values = status.lines().filter_map(|line| line.strip_prefix(key));
            let value = values.next().ok_or_else(|| format!("missing {key}"))?;
            if values.next().is_some() {
                return Err(format!("duplicate {key}"));
            }
            value.parse().map_err(|_| format!("invalid {key}"))
        };
        let filters = field("Seccomp_filters:\t")?;
        match (field("Seccomp:\t")?, filters) {
            (0, 0) | (2, 1..) => Ok(Self { pid, filters }),
            _ => Err("inconsistent worker seccomp status".into()),
        }
    }

    fn require_locked(&self) -> Result<()> {
        if self.filters == 0 {
            return Err("missing seccomp filter".into());
        }
        Ok(())
    }

    fn verify_transition(&self, locked: &Self) -> Result<()> {
        // Inherited filters may already put the process in mode 2.
        locked.require_locked()?;
        if locked.pid != self.pid || self.filters.checked_add(1) != Some(locked.filters) {
            return Err("worker identity or seccomp transition not verified".into());
        }
        Ok(())
    }
}

fn attest_worker(group: &Path) -> Result<WorkerPolicy> {
    let executable = fs::metadata(std::env::current_exe().map_err(|e| e.to_string())?)
        .map_err(|e| e.to_string())?;
    let pids = fs::read_to_string(group.join("cgroup.procs")).map_err(|e| e.to_string())?;
    let mut found = None;
    for pid in pids.lines() {
        if !pid.bytes().all(|b| b.is_ascii_digit()) {
            return Err("invalid kernel PID".into());
        }
        let proc = Path::new("/proc").join(pid);
        let Ok(metadata) = fs::metadata(proc.join("exe")) else {
            continue;
        };
        if metadata.ino() != executable.ino() || metadata.dev() != executable.dev() {
            continue;
        }
        let status = fs::read_to_string(proc.join("status")).map_err(|e| e.to_string())?;
        let policy =
            WorkerPolicy::observe(pid.parse().map_err(|_| "invalid kernel PID")?, &status)?;
        for namespace in ["user", "mnt", "pid", "net", "ipc", "uts", "cgroup"] {
            let local = fs::read_link(Path::new("/proc/self/ns").join(namespace))
                .map_err(|e| e.to_string())?;
            let remote =
                fs::read_link(proc.join("ns").join(namespace)).map_err(|e| e.to_string())?;
            if local == remote {
                return Err(format!("worker namespace not isolated: {namespace}"));
            }
        }
        if found.replace(policy).is_some() {
            return Err("multiple VMM workers in scope".into());
        }
    }
    found.ok_or_else(|| "missing attested VMM worker".into())
}

fn send(byte: u8) -> Result<()> {
    let mut channel = std::io::stdout().lock();
    channel
        .write_all(&[byte])
        .and_then(|_| channel.flush())
        .map_err(|e| e.to_string())
}

fn read_bytes<R: Read>(reader: &mut R, output: &mut Vec<u8>, maximum: usize) -> Result<bool> {
    let mut buffer = [0; 128];
    loop {
        match reader.read(&mut buffer) {
            Ok(0) => return Ok(true),
            Ok(n) => {
                if output.len() + n > maximum {
                    return Err("control channel size limit".into());
                }
                output.extend_from_slice(&buffer[..n]);
            }
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => return Ok(false),
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e.to_string()),
        }
    }
}

/// No guest console or guest events are accepted on this channel. Only B/R/D
/// from the worker, and H from its controller, are valid bounded control bytes.
pub fn watchdog(mode: &str, id: &str) -> Result<()> {
    let case = Case::parse(mode)?;
    let (_protection, parent) = control_context(id, mode)?;
    let name = unit("worker", id)?;
    let group = parent.join(&name);
    if group.exists() {
        return Err("worker unit already exists".into());
    }
    let mut command = scope_command(
        &name,
        case.memory(),
        16,
        if matches!(mode, "gui" | "wine" | "wow") {
            610
        } else if mode == "display" {
            58
        } else {
            10
        },
    )?;
    sandbox_command(&mut command, case)?;
    command
        .stdin(if case.is_analysis() {
            disk::worker_input()?
        } else {
            Stdio::piped()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    security::arm_parent_death(&mut command);
    security::close_extra_fds(&mut command, None);
    let mut child = command.spawn().map_err(|e| e.to_string())?;
    drop(command);
    let mut acknowledgement = child.stdin.take();
    let mut output = child.stdout.take().ok_or("missing worker status channel")?;
    let mut errors = child.stderr.take().ok_or("missing worker error channel")?;
    security::nonblocking(output.as_raw_fd())?;
    security::nonblocking(errors.as_raw_fd())?;
    security::nonblocking(0)?;
    let start = Instant::now();
    let mut lease = Instant::now();
    let mut heartbeat = Instant::now();
    let mut ready = false;
    let mut done = false;
    let mut received = 0;
    let mut error_bytes = 0;
    let mut prepared = None;
    let mut diagnostics = Vec::new();
    let mut child_status = None;
    let mut memory_events = None;
    let mut memory_peak = None;
    let mut peak_bytes = 0u64;
    let result: Result<u8> = (|| {
        loop {
            let mut incoming = Vec::new();
            let eof = read_bytes(&mut std::io::stdin(), &mut incoming, 64)?;
            if eof || incoming.iter().any(|b| *b != b'H') {
                return Err("controller disconnected or sent invalid lease".into());
            }
            if !incoming.is_empty() {
                lease = Instant::now();
            }
            if lease.elapsed() > Duration::from_secs(1) {
                return Err("controller lease expired".into());
            }
            let mut bytes = Vec::new();
            let control_eof = read_bytes(&mut output, &mut bytes, 8)?;
            received += bytes.len();
            if received > 3 {
                return Err("excess worker control data".into());
            }
            for byte in bytes {
                match byte {
                    b'B' if prepared.is_none() && !ready && !done => {
                        security::verify_group(&group, case.memory(), 16)?;
                        prepared = Some(attest_worker(&group)?);
                        memory_events = Some(
                            fs::File::open(group.join("memory.events"))
                                .map_err(|e| e.to_string())?,
                        );
                        memory_peak = Some(
                            fs::File::open(group.join("memory.peak")).map_err(|e| e.to_string())?,
                        );
                        if case.is_analysis() {
                            send(b'B')?;
                        } else {
                            acknowledgement
                                .as_mut()
                                .ok_or("missing ack pipe")?
                                .write_all(b"G")
                                .map_err(|e| e.to_string())?;
                        }
                    }
                    b'R' if !ready && !done => {
                        let before = prepared
                            .as_ref()
                            .ok_or("worker missing setup attestation")?;
                        security::verify_group(&group, case.memory(), 16)?;
                        before.verify_transition(&attest_worker(&group)?)?;
                        // The worker is blocked before KVM_RUN. For disk sessions
                        // only the controller owns the other end of its socket.
                        if !case.is_analysis() {
                            acknowledgement
                                .as_mut()
                                .ok_or("missing ack pipe")?
                                .write_all(b"A")
                                .map_err(|e| e.to_string())?;
                        }
                        ready = true;
                        send(b'R')?;
                        if case == Case::FrozenWorker {
                            helper_status(&["kill", "--kill-whom=all", "--signal=STOP", &name])?;
                        }
                    }
                    b'D' if ready && !done => done = true,
                    _ => return Err("invalid worker control protocol".into()),
                }
            }
            let mut diagnostic = Vec::new();
            let data_eof = read_bytes(&mut errors, &mut diagnostic, 4096)?;
            error_bytes += diagnostic.len();
            if error_bytes > 4096 {
                return Err("worker diagnostic budget exceeded".into());
            }
            diagnostics.extend(diagnostic);
            if let Some(file) = &memory_peak {
                let mut buffer = [0; 64];
                if let Ok(length) = file.read_at(&mut buffer, 0)
                    && let Ok(text) = std::str::from_utf8(&buffer[..length])
                    && let Ok(value) = text.trim().parse::<u64>()
                {
                    peak_bytes = peak_bytes.max(value);
                }
            }
            if child_status.is_none() {
                child_status = child.try_wait().map_err(|e| e.to_string())?;
            }
            if let Some(status) = child_status
                && control_eof
                && data_eof
            {
                if case.is_analysis() && (!status.success() || !done || !ready) {
                    return Err(format!(
                        "analysis worker failed or incomplete ({status}), data bytes={}",
                        diagnostics.len()
                    ));
                }
                if case == Case::MemoryLimit && !status.success() {
                    let mut events = [0u8; 2048];
                    let kernel_events = memory_events
                        .as_ref()
                        .and_then(|file: &fs::File| file.read_at(&mut events, 0).ok())
                        .map(|length| String::from_utf8_lossy(&events[..length]).into_owned())
                        .unwrap_or_default();
                    let killed = kernel_events.lines().any(|line| {
                        line.strip_prefix("oom_kill ")
                            .and_then(|s| s.parse::<u64>().ok())
                            .is_some_and(|n| n > 0)
                    });
                    let hit_limit = kernel_events.lines().any(|line| {
                        line.strip_prefix("max ")
                            .and_then(|s| s.parse::<u64>().ok())
                            .is_some_and(|n| n > 0)
                    });
                    return if (killed && hit_limit) || oom_observed(&name)? {
                        Ok(b'O')
                    } else {
                        Err(format!(
                            "worker failure was not a verified cgroup OOM kill: {status}; events={kernel_events:?}; diagnostic={:?}",
                            String::from_utf8_lossy(&diagnostics)
                        ))
                    };
                }
                return if status.success() && ready && done {
                    Ok(b'D')
                } else {
                    Err(format!(
                        "worker failed: {status}; diagnostic={:?}",
                        String::from_utf8_lossy(&diagnostics)
                    ))
                };
            }
            let deadline = if matches!(case, Case::HungWorker | Case::FrozenWorker) {
                2
            } else if matches!(mode, "gui" | "wine" | "wow") {
                605
            } else if mode == "display" {
                54
            } else {
                7
            };
            if start.elapsed() > Duration::from_secs(deadline) {
                terminate_scope(&parent, id)?;
                let _ = child.wait();
                return if matches!(case, Case::HungWorker | Case::FrozenWorker) && ready {
                    Ok(b'T')
                } else {
                    Err("worker deadline expired".into())
                };
            }
            if heartbeat.elapsed() > Duration::from_millis(100) {
                send(b'H')?;
                heartbeat = Instant::now();
            }
            let mut fds = [
                libc::pollfd {
                    fd: 0,
                    events: libc::POLLIN,
                    revents: 0,
                },
                libc::pollfd {
                    fd: if control_eof { -1 } else { output.as_raw_fd() },
                    events: libc::POLLIN,
                    revents: 0,
                },
                libc::pollfd {
                    fd: if data_eof { -1 } else { errors.as_raw_fd() },
                    events: libc::POLLIN,
                    revents: 0,
                },
            ];
            // SAFETY: three initialized pollfd entries; negative fd entries are ignored by kernel.
            unsafe {
                libc::poll(fds.as_mut_ptr(), 3, 10);
            }
        }
    })();
    // Every result, including EOF, parser failure, or failed attestation,
    // terminates/verifies the entire worker cgroup before reporting disposal.
    let cleanup = terminate_scope(&parent, id);
    if child.try_wait().ok().flatten().is_none() {
        let _ = child.kill();
        let _ = child.wait();
    }
    cleanup?;
    eprintln!(
        "RESOURCE measured: worker_peak_bytes={peak_bytes}; case={}",
        case.name()
    );
    if case.is_analysis() && matches!(result, Ok(b'D')) {
        for line in diagnostics.split(|b| *b == b'\n') {
            if let Some(fields) = line.strip_prefix(b"A4 ERROR ")
                && fields.len() < 16
                && fields.iter().all(|b| b.is_ascii_digit() || *b == b' ')
            {
                return Err(format!(
                    "guest check failed (line, errno) {}",
                    String::from_utf8_lossy(fields)
                ));
            }
        }
        let broker_mode = match mode {
            "gui" => BrokerMode::Gui,
            "wine" => BrokerMode::Wine,
            "wow" => BrokerMode::Wow,
            "file" | "app" | "sim" | "fetch-sim" | "fetch-vpn" | "fetch-url" => BrokerMode::File,
            _ => BrokerMode::Fixture,
        };
        let report = broker(&diagnostics, broker_mode)?;
        eprintln!("A4_VALID {report}");
    }
    match result {
        Ok(byte) => send(byte),
        Err(error) => {
            let _ = send(b'E');
            Err(error)
        }
    }
}

pub fn manager(mode: &str, id: &str) -> Result<()> {
    let (protection, parent) = control_context(id, mode)?;
    let root = SessionRoot::open(Path::new(ROOT), &protection)?;
    if mode == "recover" {
        let pending = root.pending()?;
        for orphan in &pending {
            terminate_scope(&parent, orphan)?;
            terminate_named_scope(&parent, &format!("vm-netsim-{orphan}.scope"))?;
            terminate_named_scope(&parent, &format!("vm-egress-{orphan}.scope"))?;
            root.retire_orphan_after_worker_exit(orphan)?;
        }
        println!(
            "RECOVERY verified: {} orphan sessions retired; no persisted keys",
            pending.len()
        );
        return Ok(());
    }
    let case = Case::parse(mode)?;
    // stdin belongs only to the launcher. It is never forwarded to the VM.
    let watch_cancel = mode == "analysis"
        && std::fs::metadata("/proc/self/fd/0").is_ok_and(|m| {
            use std::os::unix::fs::FileTypeExt;
            m.file_type().is_fifo()
        });
    if watch_cancel {
        security::nonblocking(0)?;
    }
    let mut command = Command::new(std::env::current_exe().map_err(|e| e.to_string())?);
    environment(&mut command);
    command
        .args(["__secure-watchdog-v1", mode, id])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit());
    // Fail-Closed on unrecovered orphan sessions before reading untrusted intake
    // or spawning helper scopes.
    let mut store = root.create(id)?;
    if let Err(e) = store.preflight() {
        store.finish()?;
        return Err(e);
    }
    // Watchdog intentionally survives controller death to revoke the lease.
    let mut disk = if case.is_analysis() {
        match disk::attach(&mut command, mode, &parent, id) {
            Ok(d) => Some(d),
            Err(e) => {
                store.finish()?;
                return Err(e);
            }
        }
    } else {
        None
    };
    security::close_extra_fds(&mut command, if disk.is_some() { Some(64) } else { None });
    let mut granted = false;
    let mut watcher = match command.spawn() {
        Ok(child) => child,
        Err(error) => {
            store.finish()?;
            return Err(error.to_string());
        }
    };
    drop(command);
    let mut lease = watcher.stdin.take().ok_or("missing watchdog lease")?;
    let mut status = watcher.stdout.take().ok_or("missing watchdog status")?;
    security::nonblocking(status.as_raw_fd())?;
    let start = Instant::now();
    let mut heartbeat = Instant::now();
    let mut last_send: Option<Instant> = None;
    let mut injected = false;
    let mut completed = false;
    let mut ready = false;
    let outcome: Result<()> = (|| {
        loop {
            if watch_cancel {
                let mut cancel = Vec::new();
                let cancel_eof = read_bytes(&mut std::io::stdin(), &mut cancel, 1)?;
                if cancel_eof || !cancel.is_empty() {
                    return Err("analysis cancelled".into());
                }
            }
            let mut bytes = Vec::new();
            let eof = read_bytes(&mut status, &mut bytes, 64)?;
            for byte in bytes {
                heartbeat = Instant::now();
                match byte {
                    b'H' => {}
                    b'B' if !ready && !granted => {
                        disk.as_ref().ok_or("unexpected disk grant")?.grant()?;
                        granted = true;
                    }
                    b'R' if !ready && (disk.is_none() || granted) => {
                        if let Some(d) = &disk {
                            d.authorize_run()?;
                        }
                        ready = true;
                        println!(
                            "WORKER OS policies verified: namespaces, seccomp, cgroup limits; case={}",
                            case.name()
                        );
                        if !injected {
                            injected = true;
                            match case {
                                Case::ManagerCrash => security::kill_self_for_test(),
                                Case::WatchdogDies => {
                                    security::signal_process(watcher.id(), libc::SIGKILL)?
                                }
                                Case::WatchdogStops => {
                                    security::signal_process(watcher.id(), libc::SIGSTOP)?
                                }
                                _ => {}
                            }
                        }
                    }
                    b'D' if ready
                        && matches!(
                            case,
                            Case::Linux
                                | Case::Analysis
                                | Case::Gui
                                | Case::Wine
                                | Case::Wow
                                | Case::MockNet
                                | Case::Download
                                | Case::Hello
                        ) =>
                    {
                        completed = true
                    }
                    b'T' if matches!(case, Case::HungWorker | Case::FrozenWorker) => {
                        completed = true
                    }
                    b'O' if case == Case::MemoryLimit => completed = true,
                    b'E' => return Err("watchdog rejected worker/lease/policy".into()),
                    _ => return Err("invalid watchdog control protocol".into()),
                }
            }
            if ready
                && !completed
                && let Some(d) = &mut disk
            {
                d.poll(&mut store)?;
            }
            if case == Case::WatchdogDies
                && injected
                && watcher.try_wait().map_err(|e| e.to_string())?.is_some()
            {
                let deadline = Instant::now();
                while !group_empty(&parent.join(unit("worker", id)?))?
                    && deadline.elapsed() < Duration::from_millis(800)
                {
                    sleep(Duration::from_millis(10));
                }
                if !group_empty(&parent.join(unit("worker", id)?))? {
                    return Err("watchdog death did not kill its worker tree".into());
                }
                completed = true;
                break;
            }
            if case == Case::WatchdogStops
                && injected
                && heartbeat.elapsed() > Duration::from_secs(1)
            {
                terminate_scope(&parent, id)?;
                security::signal_process(watcher.id(), libc::SIGKILL)?;
                let _ = watcher.wait();
                completed = true;
                break;
            }
            if eof && let Some(exit) = watcher.try_wait().map_err(|e| e.to_string())? {
                if !exit.success() || !completed {
                    return Err("watchdog exited without verified completion".into());
                }
                break;
            }
            if (eof && !completed)
                || heartbeat.elapsed() > Duration::from_secs(2)
                || start.elapsed()
                    > Duration::from_secs(if matches!(mode, "gui" | "wine" | "wow") {
                        615
                    } else if mode == "display" {
                        60
                    } else if matches!(mode, "fetch-vpn" | "fetch-url") {
                        // A real TLS session over the VPN; the VM's own alarm is 55 s.
                        45
                    } else {
                        12
                    })
            {
                return Err("independent watchdog heartbeat/deadline failure".into());
            }
            if !completed
                && !(case == Case::WatchdogDies && injected)
                && last_send.is_none_or(|t| t.elapsed() >= Duration::from_millis(100))
            {
                lease
                    .write_all(b"H")
                    .map_err(|_| "watchdog lease channel closed")?;
                last_send = Some(Instant::now());
            }
            if let Some(d) = &disk {
                d.wait(status.as_raw_fd())?;
            } else {
                sleep(Duration::from_millis(20));
            }
        }
        if completed {
            if let Some(d) = &mut disk {
                d.verify(&mut store, mode)?;
            }
            Ok(())
        } else {
            Err("session incomplete".into())
        }
    })();
    drop(lease);
    // The mock download cannot leave the controller before cleanup succeeds.
    let pending = if matches!(mode, "fetch-sim" | "fetch-url") && outcome.is_ok() {
        disk.take().and_then(disk::Disk::into_sample)
    } else {
        None
    };
    drop(disk);
    if watcher.try_wait().ok().flatten().is_none() {
        let _ = security::signal_process(watcher.id(), libc::SIGKILL);
        let _ = watcher.wait();
    }
    let worker_done = terminate_scope(&parent, id);
    let netsim_done = if matches!(case, Case::MockNet | Case::Download) {
        terminate_named_scope(&parent, &format!("vm-netsim-{id}.scope"))
    } else {
        Ok(())
    };
    if worker_done.is_err() || netsim_done.is_err() {
        root.quarantine()?;
        return Err("worker or helper release unconfirmed; session quarantined".into());
    }
    store.finish()?;
    if outcome.is_ok() && mode == "fetch-sim" {
        pending.ok_or("missing download")?.release_download()?;
    } else if outcome.is_ok() && mode == "fetch-url" {
        pending.ok_or("missing download")?.release_url_download()?;
    }
    println!(
        "SESSION disposed: key wiped, encrypted overlay retired, worker cgroup empty; case={}",
        case.name()
    );
    outcome
}

pub fn selftest() -> Result<()> {
    for case in [
        Case::Hello,
        Case::Linux,
        Case::HungWorker,
        Case::FrozenWorker,
        Case::WatchdogDies,
        Case::WatchdogStops,
    ] {
        println!("SECURE TEST: {}", case.name());
        if !launch(case.name())?.success() {
            return Err(format!("secure test failed: {}", case.name()));
        }
        println!("PASS: {}", case.name());
    }
    println!("SECURE TEST: manager-crash and restart recovery");
    if launch(Case::ManagerCrash.name())?.success() {
        return Err("controller crash did not occur".into());
    }
    // A new launch must be rejected until explicit recovery verifies disposal.
    if launch(Case::Hello.name())?.success() {
        return Err("unfinished session did not block launch".into());
    }
    if !launch("recover")?.success() || !launch(Case::Linux.name())?.success() {
        return Err("crash recovery/relaunch failed".into());
    }
    println!("PASS: manager-crash, fail-closed startup, recovery and Linux relaunch");
    println!("PASS: secure profile selftest; general analysis execution remains blocked");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    const BASE: &str = "Threads:\t1\nTracerPid:\t0\nNoNewPrivs:\t1\n\
             CapInh:\t0000000000000000\nCapPrm:\t0000000000000000\n\
             CapEff:\t0000000000000000\nCapBnd:\t0000000000000000\n\
             CapAmb:\t0000000000000000\n";

    fn observed(pid: u32, mode: u32, filters: u32) -> WorkerPolicy {
        let status = format!("{BASE}Seccomp:\t{mode}\nSeccomp_filters:\t{filters}\n");
        WorkerPolicy::observe(pid, &status).unwrap()
    }

    #[test]
    fn only_a_new_filter_on_the_same_worker_permits_start() {
        let initial = observed(99, 0, 0);
        let first = observed(99, 2, 1);
        let second = observed(99, 2, 2);
        assert!(initial.verify_transition(&first).is_ok());
        assert!(first.verify_transition(&second).is_ok());
        assert!(initial.require_locked().is_err());
        assert!(initial.verify_transition(&initial).is_err());
        assert!(first.verify_transition(&first).is_err());
        assert!(initial.verify_transition(&second).is_err());
        assert!(first.verify_transition(&observed(100, 2, 2)).is_err());
        assert!(observed(99, 2, u32::MAX).verify_transition(&first).is_err());
    }

    #[test]
    fn incomplete_or_inconsistent_os_evidence_is_rejected() {
        let mut fixture = String::from(BASE);
        for fields in [
            "",
            "Seccomp:\t2\n",
            "Seccomp:\t2\nSeccomp_filters:\t0\n",
            "Seccomp:\t0\nSeccomp_filters:\t1\n",
            "Seccomp:\t2\nSeccomp_filters:\t?\n",
            "Seccomp:\t2\nSeccomp_filters:\t1\nSeccomp_filters:\t1\n",
        ] {
            assert!(WorkerPolicy::observe(1, &format!("{fixture}{fields}")).is_err());
        }
        fixture.push_str("Seccomp:\t2\nSeccomp_filters:\t1\n");
        assert!(WorkerPolicy::observe(1, &fixture).is_ok());
        for (before, after) in [
            ("Threads:\t1", "Threads:\t2"),
            ("TracerPid:\t0", "TracerPid:\t5"),
            ("NoNewPrivs:\t1", "NoNewPrivs:\t0"),
            ("CapAmb:\t0", "CapAmb:\t1"),
        ] {
            assert!(WorkerPolicy::observe(1, &fixture.replace(before, after)).is_err());
        }
    }

    #[test]
    fn control_targets_cannot_be_supplied_by_untrusted_paths() {
        for id in [
            "../other",
            "",
            "vm-worker-other.scope",
            "0123456789abcdef0123456789abcdeF",
        ] {
            assert!(unit("worker", id).is_err());
        }
        assert!(unit("worker", "0123456789abcdef0123456789abcdef").is_ok());
        assert!(unit("anything", "0123456789abcdef0123456789abcdef").is_err());
        assert!(Case::parse("linux --image /tmp/sample").is_err());
    }
    #[test]
    fn control_channel_rejects_oversized_records() {
        let mut input = std::io::Cursor::new(vec![b'H'; 129]);
        let mut output = Vec::new();
        assert!(read_bytes(&mut input, &mut output, 64).is_err());
    }
}
