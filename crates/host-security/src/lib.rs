//! Linux host mechanisms, separate from portable VM models.
#![cfg(all(target_os = "linux", target_arch = "x86_64"))]
mod filter;
mod memory;
mod relay;
pub use filter::{lock_broker, lock_egress, lock_net_sim, lock_vault_custody, lock_worker};
pub use memory::{LockedBytes, PrivateBytes, zeroize_slice};
pub use relay::relay;
use std::fs;
use std::io;
use std::os::fd::RawFd;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::Command;
pub use zeroize::Zeroize;

pub type Result<T> = std::result::Result<T, String>;
pub const CONTROLLER_MEMORY: u64 = 64 * 1024 * 1024;
pub const WOW_CONTROLLER_MEMORY: u64 = 160 * 1024 * 1024;
pub const WORKER_MEMORY: u64 = 128 * 1024 * 1024;
pub const WOW_WORKER_MEMORY: u64 = 480 * 1024 * 1024;
pub const NETSIM_MEMORY: u64 = 32 * 1024 * 1024;
const WORKER_ADDRESS_SPACE: u64 = 512 * 1024 * 1024;
const WOW_WORKER_ADDRESS_SPACE: u64 = 768 * 1024 * 1024;

#[derive(Debug)]
pub struct ProtectedController {
    group: PathBuf,
}
impl ProtectedController {
    pub fn group(&self) -> &Path {
        &self.group
    }
}

pub fn current_group() -> Result<PathBuf> {
    let membership = fs::read_to_string("/proc/self/cgroup").map_err(|e| e.to_string())?;
    let path = membership
        .lines()
        .find_map(|s| s.strip_prefix("0::/"))
        .ok_or("cgroup v2 required")?;
    if path.split('/').any(|s| s == ".." || s == ".") {
        return Err("invalid cgroup path".into());
    }
    Ok(Path::new("/sys/fs/cgroup").join(path))
}

pub fn verify_group(group: &Path, memory: u64, tasks: u64) -> Result<()> {
    for (file, expected) in [
        ("memory.max", memory.to_string()),
        ("memory.swap.max", "0".into()),
        ("pids.max", tasks.to_string()),
        ("cpu.max", "100000 100000".into()),
    ] {
        let actual =
            fs::read_to_string(group.join(file)).map_err(|e| format!("read {file}: {e}"))?;
        if actual.trim() != expected {
            return Err(format!(
                "{file}: required {expected}, observed {}",
                actual.trim()
            ));
        }
    }
    Ok(())
}

fn limit(resource: libc::__rlimit_resource_t, amount: u64) -> Result<()> {
    let value = libc::rlimit {
        rlim_cur: amount,
        rlim_max: amount,
    };
    // SAFETY: valid initialized rlimit, Linux resource constant.
    if unsafe { libc::setrlimit(resource, &value) } != 0 {
        return Err(io::Error::last_os_error().to_string());
    }
    Ok(())
}

pub fn no_dumps() -> Result<()> {
    limit(libc::RLIMIT_CORE, 0)?;
    // SAFETY: scalar prctl parameters with no pointers.
    if unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0) } != 0 {
        return Err("cannot disable dumps".into());
    }
    // SAFETY: no_new_privs can only be enabled and is inherited across exec.
    if unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) } != 0 {
        return Err("cannot set no_new_privs".into());
    }
    Ok(())
}

pub fn protect_controller() -> Result<ProtectedController> {
    protect_controller_with_memory(CONTROLLER_MEMORY)
}

pub fn protect_controller_with_memory(memory: u64) -> Result<ProtectedController> {
    let group = current_group()?;
    verify_group(&group, memory, 32)?;
    no_dumps()?;
    limit(libc::RLIMIT_FSIZE, 8 * 1024 * 1024)?;
    limit(libc::RLIMIT_NOFILE, 128)?;
    Ok(ProtectedController { group })
}

/// Before image loading. No guest runs until lock_worker succeeds later.
pub fn prepare_worker() -> Result<()> {
    prepare_worker_limits(8, WORKER_ADDRESS_SPACE)
}
pub fn prepare_gui_worker() -> Result<()> {
    prepare_worker_limits(600, WORKER_ADDRESS_SPACE)
}
pub fn prepare_wow_worker() -> Result<()> {
    prepare_worker_limits(600, WOW_WORKER_ADDRESS_SPACE)
}
fn prepare_worker_limits(cpu: u64, address_space: u64) -> Result<()> {
    // SAFETY: credential queries have no pointers.
    if unsafe { libc::geteuid() } != 65534 || unsafe { libc::getegid() } != 65534 {
        return Err("worker namespace uid/gid must be 65534".into());
    }
    for map_path in ["/proc/self/uid_map", "/proc/self/gid_map"] {
        let map = fs::read_to_string(map_path).map_err(|e| e.to_string())?;
        let fields: Vec<_> = map.split_whitespace().collect();
        if fields.len() != 3 || fields[0] != "65534" || fields[2] != "1" {
            return Err(format!("single mapped worker id required: {map_path}"));
        }
    }
    let status = fs::read_to_string("/proc/self/status").map_err(|e| e.to_string())?;
    for required in [
        "CapInh:\t0000000000000000",
        "CapPrm:\t0000000000000000",
        "CapEff:\t0000000000000000",
        "CapBnd:\t0000000000000000",
        "CapAmb:\t0000000000000000",
    ] {
        if !status.lines().any(|s| s.trim() == required) {
            return Err(format!("worker capabilities remain: {required}"));
        }
    }
    let hostname = fs::read_to_string("/proc/sys/kernel/hostname").map_err(|e| e.to_string())?;
    if hostname.trim() != "vm-worker" {
        return Err("worker hostname not isolated".into());
    }
    verify_worker_environment()?;
    // Host paths and identity files must be absent even before syscall filtering.
    for forbidden in [
        "/home", "/root", "/sys", "/run", "/var", "/etc", "/mnt", "/media", "/opt", "/srv", "/boot",
    ] {
        require_absent(Path::new(forbidden))?;
    }
    verify_worker_dev()?;
    verify_worker_netns()?;
    let command = fs::read_to_string("/proc/1/comm").map_err(|e| e.to_string())?;
    if command.trim() != "bwrap" {
        return Err("private PID namespace with bwrap init required".into());
    }
    // No guest runs yet: permit namespace inspection during the two-phase
    // startup. lock_worker disables dumpability before installing seccomp.
    limit(libc::RLIMIT_CORE, 0)?;
    // SAFETY: scalar, irreversible no_new_privs enable.
    if unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) } != 0 {
        return Err("cannot set worker no_new_privs".into());
    }
    limit(libc::RLIMIT_NOFILE, 32)?;
    limit(libc::RLIMIT_NPROC, 16)?;
    limit(libc::RLIMIT_AS, address_space)?;
    limit(libc::RLIMIT_CPU, cpu)?;
    limit(libc::RLIMIT_FSIZE, 0)?;
    Ok(())
}

fn require_absent(path: &Path) -> Result<()> {
    match fs::symlink_metadata(path) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(format!("cannot inspect {}: {e}", path.display())),
        Ok(_) => Err(format!("unexpected sandbox entry: {}", path.display())),
    }
}

fn verify_worker_environment() -> Result<()> {
    let mut vars: Vec<(String, String)> = Vec::new();
    for (k, v) in std::env::vars_os() {
        let k = k.into_string().map_err(|_| "non-UTF8 worker env key")?;
        let v = v.into_string().map_err(|_| "non-UTF8 worker env value")?;
        vars.push((k, v));
    }
    vars.sort();
    if vars
        != [
            ("LANG".into(), "C".into()),
            ("LC_ALL".into(), "C".into()),
            ("PWD".into(), "/".into()),
        ]
    {
        return Err("unexpected worker environment variables".into());
    }
    Ok(())
}

fn verify_worker_dev() -> Result<()> {
    const ALLOWED: &[&str] = &[
        "console", "core", "fd", "full", "kvm", "null", "ptmx", "pts", "random", "shm", "stderr",
        "stdin", "stdout", "tty", "urandom", "zero",
    ];
    let mut saw_kvm = false;
    for entry in fs::read_dir("/dev").map_err(|e| e.to_string())? {
        let entry = entry.map_err(|e| e.to_string())?;
        let name = entry
            .file_name()
            .into_string()
            .map_err(|_| "non-UTF8 /dev entry")?;
        if !ALLOWED.contains(&name.as_str()) {
            return Err(format!("unexpected worker device: /dev/{name}"));
        }
        if name == "kvm" {
            saw_kvm = true;
        }
    }
    if !saw_kvm {
        return Err("missing /dev/kvm in worker".into());
    }
    Ok(())
}

fn verify_worker_netns() -> Result<()> {
    let devs = fs::read_to_string("/proc/net/dev").map_err(|e| e.to_string())?;
    let interfaces: Vec<&str> = devs
        .lines()
        .skip(2)
        .filter_map(|line| line.split(':').next())
        .map(str::trim)
        .filter(|name| !name.is_empty())
        .collect();
    if interfaces != ["lo"] {
        return Err(format!(
            "unexpected worker network interfaces: {interfaces:?}"
        ));
    }
    for table in [
        "/proc/net/route",
        "/proc/net/tcp",
        "/proc/net/udp",
        "/proc/net/tcp6",
        "/proc/net/udp6",
    ] {
        let text = fs::read_to_string(table).map_err(|e| format!("read {table}: {e}"))?;
        if text.lines().count() != 1 {
            return Err(format!("unexpected active worker net entry in {table}"));
        }
    }
    for table in ["/proc/net/ipv6_route", "/proc/net/if_inet6"] {
        let rows = fs::read_to_string(table).map_err(|e| format!("read {table}: {e}"))?;
        require_loopback_rows(&rows)?;
    }
    Ok(())
}

fn require_loopback_rows(rows: &str) -> Result<()> {
    if rows
        .lines()
        .all(|line| line.split_whitespace().next_back() == Some("lo"))
    {
        Ok(())
    } else {
        Err("unexpected non-loopback IPv6 entry in worker".into())
    }
}

/// Prepare an isolated mock-network or dedicated-egress simulator process:
/// zero host mounts, zero /dev/kvm, empty netns, zero capabilities.
pub fn prepare_net_helper(expected_hostname: &str) -> Result<()> {
    // SAFETY: credential queries have no pointers.
    if unsafe { libc::geteuid() } != 65534 || unsafe { libc::getegid() } != 65534 {
        return Err("net helper namespace uid/gid must be 65534".into());
    }
    for map_path in ["/proc/self/uid_map", "/proc/self/gid_map"] {
        let map = fs::read_to_string(map_path).map_err(|e| e.to_string())?;
        let fields: Vec<_> = map.split_whitespace().collect();
        if fields.len() != 3 || fields[0] != "65534" || fields[2] != "1" {
            return Err(format!("single mapped net helper id required: {map_path}"));
        }
    }
    let status = fs::read_to_string("/proc/self/status").map_err(|e| e.to_string())?;
    for required in [
        "CapInh:\t0000000000000000",
        "CapPrm:\t0000000000000000",
        "CapEff:\t0000000000000000",
        "CapBnd:\t0000000000000000",
        "CapAmb:\t0000000000000000",
    ] {
        if !status.lines().any(|s| s.trim() == required) {
            return Err(format!("net helper capabilities remain: {required}"));
        }
    }
    let hostname = fs::read_to_string("/proc/sys/kernel/hostname").map_err(|e| e.to_string())?;
    if hostname.trim() != expected_hostname {
        return Err("net helper hostname not isolated".into());
    }
    verify_worker_environment()?;
    for forbidden in [
        "/home",
        "/root",
        "/sys",
        "/run",
        "/var",
        "/etc",
        "/mnt",
        "/media",
        "/opt",
        "/srv",
        "/boot",
        "/fixtures",
        "/dev/kvm",
    ] {
        require_absent(Path::new(forbidden))?;
    }
    verify_worker_netns()?;
    let command = fs::read_to_string("/proc/1/comm").map_err(|e| e.to_string())?;
    if command.trim() != "bwrap" {
        return Err("private PID namespace with bwrap init required for net helper".into());
    }
    no_dumps()?;
    limit(libc::RLIMIT_NOFILE, 12)?;
    limit(libc::RLIMIT_NPROC, 4)?;
    limit(libc::RLIMIT_AS, NETSIM_MEMORY)?;
    limit(libc::RLIMIT_CPU, 2)?;
    limit(libc::RLIMIT_FSIZE, 0)?;
    Ok(())
}

pub fn prepare_net_sim() -> Result<()> {
    prepare_net_helper("vm-netsim")
}

pub fn random_bytes(output: &mut [u8]) -> Result<()> {
    let mut filled = 0;
    while filled < output.len() {
        // SAFETY: remaining writable slice is valid for its exact length.
        let amount = unsafe {
            libc::getrandom(
                output[filled..].as_mut_ptr().cast(),
                output.len() - filled,
                0,
            )
        };
        if amount < 0 {
            let error = io::Error::last_os_error();
            if error.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(format!("OS random source: {error}"));
        }
        if amount == 0 {
            return Err("OS random source returned zero bytes".into());
        }
        filled += amount as usize;
    }
    Ok(())
}

pub fn random_id() -> Result<String> {
    let mut bytes = [0; 16];
    random_bytes(&mut bytes)?;
    Ok(bytes.iter().map(|b| format!("{b:02x}")).collect())
}
pub fn valid_id(id: &str) -> bool {
    id.len() == 32
        && id
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

pub fn nonblocking(fd: RawFd) -> Result<()> {
    // SAFETY: fcntl takes scalar flags for a caller-owned descriptor.
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    if flags < 0 {
        return Err(io::Error::last_os_error().to_string());
    }
    // SAFETY: descriptor remains open; only the nonblocking flag is added.
    if unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) } < 0 {
        return Err(io::Error::last_os_error().to_string());
    }
    Ok(())
}

pub fn arm_parent_death(command: &mut Command) {
    // SAFETY: getpid is a no-argument process identity query.
    let parent = unsafe { libc::getpid() };
    // SAFETY: the pre_exec closure uses only async-signal-safe syscalls, no
    // allocation or locks; checking ppid closes the parent-death setup race.
    unsafe {
        command.pre_exec(move || {
            if libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL, 0, 0, 0) != 0 {
                return Err(io::Error::last_os_error());
            }
            if libc::getppid() != parent {
                return Err(io::Error::from_raw_os_error(libc::ESRCH));
            }
            Ok(())
        });
    }
}

/// Close every inherited file descriptor >= 3 before exec (optionally preserving
/// one explicit transit descriptor) so host/GUI parent FDs never leak into
/// controller, watchdog, or VMM worker processes.
pub fn close_extra_fds(command: &mut Command, keep: Option<RawFd>) {
    // SAFETY: pre_exec uses only the async-signal-safe close_range syscall with
    // CLOSE_RANGE_CLOEXEC so Rust std's internal CLOEXEC exec-error pipe remains
    // intact until execve succeeds while all other FDs >= 3 close atomically.
    unsafe {
        command.pre_exec(move || {
            let cloexec_span = |first: libc::c_uint, last: libc::c_uint| -> io::Result<()> {
                if first > last {
                    return Ok(());
                }
                if libc::syscall(
                    libc::SYS_close_range,
                    first,
                    last,
                    libc::CLOSE_RANGE_CLOEXEC as libc::c_uint,
                ) != 0
                {
                    return Err(io::Error::last_os_error());
                }
                Ok(())
            };
            match keep.and_then(|fd| u32::try_from(fd).ok()) {
                Some(fd) if fd >= 3 => {
                    cloexec_span(3, fd - 1)?;
                    if let Some(next) = fd.checked_add(1) {
                        cloexec_span(next, libc::c_uint::MAX)?;
                    }
                }
                _ => {
                    cloexec_span(3, libc::c_uint::MAX)?;
                }
            }
            Ok(())
        });
    }
}

pub fn signal_process(pid: u32, signal: i32) -> Result<()> {
    // SAFETY: scalar syscall; pidfd binds the signal to this process identity.
    let fd = unsafe { libc::syscall(libc::SYS_pidfd_open, pid, 0) };
    if fd < 0 {
        return Err(io::Error::last_os_error().to_string());
    }
    // SAFETY: fd was returned by pidfd_open and siginfo is omitted.
    let result = unsafe {
        libc::syscall(
            libc::SYS_pidfd_send_signal,
            fd,
            signal,
            std::ptr::null::<libc::siginfo_t>(),
            0,
        )
    };
    // SAFETY: exactly this newly created pidfd is closed once.
    unsafe {
        libc::close(fd as i32);
    }
    if result < 0 {
        return Err(io::Error::last_os_error().to_string());
    }
    Ok(())
}

pub fn kill_self_for_test() -> ! {
    // SAFETY: this deliberate fault injection targets only the current process.
    unsafe {
        libc::kill(libc::getpid(), libc::SIGKILL);
        libc::_exit(99);
    }
}

pub fn stop_self_for_test() {
    // SAFETY: deliberate watchdog test, only this process stops itself.
    unsafe {
        libc::raise(libc::SIGSTOP);
    }
}

/// Fixed 128MiB pressure fixture; callers must use a 64MiB worker cgroup.
pub fn memory_pressure_for_test() -> Result<()> {
    const LENGTH: usize = 128 * 1024 * 1024;
    // SAFETY: bounded anonymous mapping, never executable.
    let address = unsafe {
        libc::mmap(
            std::ptr::null_mut(),
            LENGTH,
            libc::PROT_READ | libc::PROT_WRITE,
            libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
            -1,
            0,
        )
    };
    if address == libc::MAP_FAILED {
        return Err("memory pressure mapping failed".into());
    }
    for offset in (0..LENGTH).step_by(4096) {
        // SAFETY: each touched byte is within the live mapping. Volatile stores
        // force actual page commitment for the kernel's memory limit test.
        unsafe {
            address.cast::<u8>().add(offset).write_volatile(0x5a);
        }
    }
    // SAFETY: exact mapping is released if the cgroup failed to kill the test.
    unsafe {
        libc::munmap(address, LENGTH);
    }
    Err("memory cgroup failed to stop the pressure fixture".into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn namespace_checks_reject_unknown_or_existing_entries() {
        assert!(require_absent(Path::new("/proc/self")).is_err());
        assert!(require_absent(Path::new("/proc/self/status")).is_err());
        // Traversing through a regular file produces ENOTDIR, not proof of absence.
        assert!(require_absent(Path::new("/proc/self/status/entry")).is_err());
        assert!(require_absent(Path::new("/proc/self/no-such-vm-entry")).is_ok());
    }

    #[test]
    fn network_tables_allow_only_loopback() {
        for rows in ["", "entry lo\n", "entry lo\nentry lo\n"] {
            assert!(require_loopback_rows(rows).is_ok());
        }
        for rows in ["entry eth0\n", "entry lo\nentry lo1\n", "\n"] {
            assert!(require_loopback_rows(rows).is_err());
        }
    }
}
