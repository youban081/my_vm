use crate::Result;
use std::os::fd::RawFd;

const ALLOW: u32 = 0x7fff0000;
const DENY: u32 = 0x00050000 | libc::EPERM as u32;
const KILL: u32 = 0x80000000;
const ARCH: u32 = 0xc000003e;
const KVM_RUN: u32 = 0xae80;
const KVM_IRQ_LINE: u32 = 0x4008ae61;

fn instruction(code: u16, jt: u8, jf: u8, k: u32) -> libc::sock_filter {
    libc::sock_filter { code, jt, jf, k }
}
fn allow_rule(output: &mut Vec<libc::sock_filter>, conditions: &[(u32, u32, bool)]) {
    for (index, &(offset, value, no_bits)) in conditions.iter().enumerate() {
        output.push(instruction(0x20, 0, 0, offset)); // LD ABS W
        let skip = ((conditions.len() - index - 1) * 2 + 1) as u8;
        output.push(if no_bits {
            instruction(0x45, skip, 0, value)
        }
        // JSET: reject prohibited bits
        else {
            instruction(0x15, 0, skip, value)
        }); // JEQ
    }
    output.push(instruction(0x06, 0, 0, ALLOW));
}

fn program(vcpu: RawFd, vm: RawFd) -> Vec<libc::sock_filter> {
    let mut output = vec![
        instruction(0x20, 0, 0, 4),
        instruction(0x15, 1, 0, ARCH),
        instruction(0x06, 0, 0, KILL),
    ];
    for (fd, request) in [(vcpu, KVM_RUN), (vm, KVM_IRQ_LINE)] {
        allow_rule(
            &mut output,
            &[
                (0, libc::SYS_ioctl as u32, false),
                (16, fd as u32, false),
                (24, request, false),
            ],
        );
    }
    for syscall in [libc::SYS_mmap, libc::SYS_mprotect] {
        allow_rule(
            &mut output,
            &[
                (0, syscall as u32, false),
                (32, libc::PROT_EXEC as u32, true),
            ],
        );
    }
    // FD 0 is the controller channel. FD 1 and 2 are output-only pipes.
    // VM descriptors are used through the specific ioctls above.
    for (number, fd) in [
        (libc::SYS_read, 0),
        (libc::SYS_write, 0),
        (libc::SYS_write, 1),
        (libc::SYS_write, 2),
    ] {
        allow_rule(&mut output, &[(0, number as u32, false), (16, fd, false)]);
    }
    for syscall in [
        libc::SYS_close,
        libc::SYS_fstat,
        libc::SYS_lseek,
        libc::SYS_brk,
        libc::SYS_munmap,
        libc::SYS_madvise,
        libc::SYS_futex,
        libc::SYS_rt_sigaction,
        libc::SYS_rt_sigprocmask,
        libc::SYS_rt_sigreturn,
        libc::SYS_sigaltstack,
        libc::SYS_alarm,
        libc::SYS_setitimer,
        libc::SYS_restart_syscall,
        libc::SYS_clock_gettime,
        libc::SYS_clock_nanosleep,
        libc::SYS_nanosleep,
        libc::SYS_getpid,
        libc::SYS_gettid,
        libc::SYS_getuid,
        libc::SYS_geteuid,
        libc::SYS_getgid,
        libc::SYS_getegid,
        libc::SYS_sched_yield,
        libc::SYS_exit,
        libc::SYS_exit_group,
    ] {
        allow_rule(&mut output, &[(0, syscall as u32, false)]);
    }
    output.push(instruction(0x06, 0, 0, DENY));
    output
}

/// Tightens a prepared, single-threaded worker only after image/VM setup.
pub fn lock_worker(vcpu: RawFd, vm: RawFd, kvm: RawFd) -> Result<()> {
    crate::no_dumps()?;
    let pid = std::process::id();
    let directory = std::fs::read_dir("/proc/self/fd").map_err(|e| e.to_string())?;
    for entry in directory {
        let entry = entry.map_err(|e| e.to_string())?;
        let fd: i32 = entry
            .file_name()
            .to_str()
            .ok_or("invalid FD name")?
            .parse()
            .map_err(|_| "invalid FD")?;
        if [0, 1, 2].contains(&fd) {
            // SAFETY: zeroed stat buffer is valid for fstat on an open descriptor.
            let mut st: libc::stat = unsafe { std::mem::zeroed() };
            // SAFETY: descriptor fd is listed in /proc/self/fd.
            if unsafe { libc::fstat(fd, &mut st) } != 0 {
                return Err("cannot inspect worker stdio descriptor".into());
            }
            let kind = st.st_mode & libc::S_IFMT;
            let allowed = if fd == 0 {
                kind == libc::S_IFIFO || kind == libc::S_IFSOCK
            } else {
                kind == libc::S_IFIFO
            };
            if !allowed {
                return Err(format!("unexpected worker stdio type on fd {fd}"));
            }
            continue;
        }
        if [vcpu, vm, kvm].contains(&fd) {
            continue;
        }
        let target = std::fs::read_link(entry.path()).map_err(|e| e.to_string())?;
        if target != std::path::Path::new(&format!("/proc/{pid}/fd")) {
            return Err("unexpected inherited worker descriptor".into());
        }
    }
    install(&program(vcpu, vm))?;
    probes()
}

pub(crate) fn lock_relay() -> Result<()> {
    let mut filters = net_sim_program();
    filters.pop(); // replace the terminal deny after adding relay-only rules
    allow_rule(
        &mut filters,
        &[(0, libc::SYS_poll as u32, false), (24, 2, false)],
    );
    allow_rule(
        &mut filters,
        &[(0, libc::SYS_read as u32, false), (16, 1, false)],
    );
    filters.push(instruction(0x06, 0, 0, DENY));
    install(&filters)?;
    // SAFETY: negative probe takes only scalar arguments.
    if !denied(unsafe { libc::syscall(libc::SYS_socket, libc::AF_INET, libc::SOCK_DGRAM, 0) }) {
        return Err("relay socket policy".into());
    }
    Ok(())
}

fn net_sim_program() -> Vec<libc::sock_filter> {
    let mut filters = vec![
        instruction(0x20, 0, 0, 4),
        instruction(0x15, 1, 0, ARCH),
        instruction(0x06, 0, 0, KILL),
    ];
    for (number, fd) in [
        (libc::SYS_read, 0),
        (libc::SYS_write, 0),
        (libc::SYS_write, 1),
    ] {
        allow_rule(&mut filters, &[(0, number as u32, false), (16, fd, false)]);
    }
    for number in [
        libc::SYS_close,
        libc::SYS_exit,
        libc::SYS_exit_group,
        libc::SYS_rt_sigreturn,
        libc::SYS_futex,
        libc::SYS_brk,
        libc::SYS_munmap,
        libc::SYS_clock_gettime,
    ] {
        allow_rule(&mut filters, &[(0, number as u32, false)]);
    }
    filters.push(instruction(0x06, 0, 0, DENY));
    filters
}

/// Lock the isolated mock-network process: only pre-connected FD 0 datagram and
/// FD 1 summary pipe are usable. Zero socket(), connect(), or openat() syscalls.
pub fn lock_net_sim() -> Result<()> {
    crate::prepare_net_sim()?;
    let pid = std::process::id();
    let directory = std::fs::read_dir("/proc/self/fd").map_err(|e| e.to_string())?;
    for entry in directory {
        let entry = entry.map_err(|e| e.to_string())?;
        let fd: i32 = entry
            .file_name()
            .to_str()
            .ok_or("invalid FD name")?
            .parse()
            .map_err(|_| "invalid FD")?;
        if [0, 1, 2].contains(&fd) {
            // SAFETY: zeroed stat buffer is valid for fstat on an open descriptor.
            let mut st: libc::stat = unsafe { std::mem::zeroed() };
            // SAFETY: descriptor fd is listed in /proc/self/fd.
            if unsafe { libc::fstat(fd, &mut st) } != 0 {
                return Err("cannot inspect netsim stdio descriptor".into());
            }
            let kind = st.st_mode & libc::S_IFMT;
            let allowed = if fd == 0 {
                kind == libc::S_IFSOCK
            } else if fd == 1 {
                kind == libc::S_IFIFO
            } else {
                kind == libc::S_IFCHR
            };
            if !allowed {
                return Err(format!("unexpected netsim stdio type on fd {fd}"));
            }
            continue;
        }
        let target = std::fs::read_link(entry.path()).map_err(|e| e.to_string())?;
        if target != std::path::Path::new(&format!("/proc/{pid}/fd")) {
            return Err("unexpected inherited netsim descriptor".into());
        }
    }
    install(&net_sim_program())?;
    for (family, kind) in [
        (libc::AF_INET, libc::SOCK_STREAM),
        (libc::AF_INET6, libc::SOCK_STREAM),
        (libc::AF_UNIX, libc::SOCK_STREAM),
        (libc::AF_NETLINK, libc::SOCK_RAW),
        (libc::AF_PACKET, libc::SOCK_RAW),
    ] {
        // SAFETY: fixed negative syscall probe; no outbound traffic attempted.
        let value = unsafe { libc::syscall(libc::SYS_socket, family, kind, 0) };
        if !denied(value) {
            if value >= 0 {
                // SAFETY: close unexpectedly created descriptor.
                unsafe {
                    libc::close(value as i32);
                }
            }
            return Err("netsim socket denial probe failed".into());
        }
    }
    let path = c"/proc/self/status";
    // SAFETY: fixed NUL-terminated path; must be denied by seccomp.
    let fd = unsafe {
        libc::syscall(
            libc::SYS_openat,
            libc::AT_FDCWD,
            path.as_ptr(),
            libc::O_RDONLY,
            0,
        )
    };
    if !denied(fd) {
        if fd >= 0 {
            // SAFETY: close unexpectedly opened descriptor.
            unsafe {
                libc::close(fd as i32);
            }
        }
        return Err("netsim openat denial probe failed".into());
    }
    Ok(())
}

fn egress_program() -> Vec<libc::sock_filter> {
    let mut filters = vec![
        instruction(0x20, 0, 0, 4),
        instruction(0x15, 1, 0, ARCH),
        instruction(0x06, 0, 0, KILL),
    ];
    for (number, fd) in [
        (libc::SYS_read, 0),
        (libc::SYS_write, 0),
        (libc::SYS_write, 1),
        (libc::SYS_read, 3),
        (libc::SYS_write, 3),
        (libc::SYS_recvfrom, 3),
    ] {
        allow_rule(&mut filters, &[(0, number as u32, false), (16, fd, false)]);
    }
    // Only allow sendto on pre-connected FD 3 with NULL dest_addr (args[4]) and 0 addrlen (args[5]).
    allow_rule(
        &mut filters,
        &[
            (0, libc::SYS_sendto as u32, false),
            (16, 3, false),
            (48, 0, false),
            (52, 0, false),
            (56, 0, false),
            (60, 0, false),
        ],
    );
    for number in [
        libc::SYS_poll,
        libc::SYS_close,
        libc::SYS_exit,
        libc::SYS_exit_group,
        libc::SYS_rt_sigreturn,
        libc::SYS_futex,
        libc::SYS_brk,
        libc::SYS_munmap,
        libc::SYS_clock_gettime,
    ] {
        allow_rule(&mut filters, &[(0, number as u32, false)]);
    }
    filters.push(instruction(0x06, 0, 0, DENY));
    filters
}

/// Lock the dedicated-egress process: ONLY pre-connected FD 0 (controller frames),
/// FD 1 (stats pipe), and FD 3 (pre-verified tunnel endpoint) are usable.
/// Zero socket(), connect(), or openat() syscalls — fallback to host network is impossible.
pub fn lock_egress() -> Result<()> {
    crate::prepare_net_helper("vm-egress")?;
    let pid = std::process::id();
    let directory = std::fs::read_dir("/proc/self/fd").map_err(|e| e.to_string())?;
    let mut saw_tunnel = false;
    for entry in directory {
        let entry = entry.map_err(|e| e.to_string())?;
        let fd: i32 = entry
            .file_name()
            .to_str()
            .ok_or("invalid FD name")?
            .parse()
            .map_err(|_| "invalid FD")?;
        if [0, 1, 2, 3].contains(&fd) {
            // SAFETY: zeroed stat buffer is valid for fstat on an open descriptor.
            let mut st: libc::stat = unsafe { std::mem::zeroed() };
            // SAFETY: descriptor fd is listed in /proc/self/fd.
            if unsafe { libc::fstat(fd, &mut st) } != 0 {
                return Err("cannot inspect egress descriptor".into());
            }
            let kind = st.st_mode & libc::S_IFMT;
            let allowed = if fd == 0 || fd == 3 {
                kind == libc::S_IFSOCK
            } else {
                kind == libc::S_IFIFO
            };
            if !allowed {
                return Err(format!("unexpected egress descriptor type on fd {fd}"));
            }
            if fd == 3 {
                // SAFETY: zeroed sockaddr_storage is a valid writable out-parameter for getpeername.
                let mut peer: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
                let mut plen = std::mem::size_of::<libc::sockaddr_storage>() as libc::socklen_t;
                // SAFETY: valid writable sockaddr_storage; verifies fd 3 is already connected.
                if unsafe {
                    libc::getpeername(
                        3,
                        (&mut peer as *mut libc::sockaddr_storage).cast(),
                        &mut plen,
                    )
                } != 0
                {
                    return Err("egress tunnel fd 3 is not pre-connected".into());
                }
                saw_tunnel = true;
            }
            continue;
        }
        let target = std::fs::read_link(entry.path()).map_err(|e| e.to_string())?;
        if target != std::path::Path::new(&format!("/proc/{pid}/fd")) {
            return Err("unexpected inherited egress descriptor".into());
        }
    }
    if !saw_tunnel {
        return Err("missing pre-connected tunnel descriptor on fd 3".into());
    }
    install(&egress_program())?;
    for (family, kind) in [
        (libc::AF_INET, libc::SOCK_STREAM),
        (libc::AF_INET6, libc::SOCK_STREAM),
        (libc::AF_UNIX, libc::SOCK_STREAM),
        (libc::AF_NETLINK, libc::SOCK_RAW),
        (libc::AF_PACKET, libc::SOCK_RAW),
    ] {
        // SAFETY: fixed negative syscall probe; no outbound traffic attempted.
        let value = unsafe { libc::syscall(libc::SYS_socket, family, kind, 0) };
        if !denied(value) {
            if value >= 0 {
                // SAFETY: close unexpectedly created descriptor.
                unsafe {
                    libc::close(value as i32);
                }
            }
            return Err("egress socket denial probe failed".into());
        }
    }
    let path = c"/proc/self/status";
    // SAFETY: fixed NUL-terminated path; must be denied by seccomp.
    let fd = unsafe {
        libc::syscall(
            libc::SYS_openat,
            libc::AT_FDCWD,
            path.as_ptr(),
            libc::O_RDONLY,
            0,
        )
    };
    if !denied(fd) {
        if fd >= 0 {
            // SAFETY: close unexpectedly opened descriptor.
            unsafe {
                libc::close(fd as i32);
            }
        }
        return Err("egress openat denial probe failed".into());
    }
    Ok(())
}

fn vault_custody_program() -> Vec<libc::sock_filter> {
    let mut filters = vec![
        instruction(0x20, 0, 0, 4),
        instruction(0x15, 1, 0, ARCH),
        instruction(0x06, 0, 0, KILL),
    ];
    for (number, fd) in [(libc::SYS_read, 0), (libc::SYS_write, 0)] {
        allow_rule(&mut filters, &[(0, number as u32, false), (16, fd, false)]);
    }
    // Allow anonymous private non-exec mmap only (fd == -1, no MAP_SHARED, no PROT_EXEC).
    allow_rule(
        &mut filters,
        &[
            (0, libc::SYS_mmap as u32, false),
            (32, libc::PROT_EXEC as u32, true),
            (40, libc::MAP_SHARED as u32, true),
            (48, u32::MAX, false),
            (52, u32::MAX, false),
        ],
    );
    allow_rule(
        &mut filters,
        &[
            (0, libc::SYS_mprotect as u32, false),
            (32, libc::PROT_EXEC as u32, true),
        ],
    );
    // Restrict madvise strictly to dump-exclusion, fork-wipe, and arena reclaim.
    for advice in [
        libc::MADV_DONTDUMP,
        libc::MADV_WIPEONFORK,
        libc::MADV_DONTNEED,
    ] {
        allow_rule(
            &mut filters,
            &[
                (0, libc::SYS_madvise as u32, false),
                (32, advice as u32, false),
            ],
        );
    }
    for number in [
        libc::SYS_munmap,
        libc::SYS_mlock,
        libc::SYS_munlock,
        libc::SYS_brk,
        libc::SYS_getrandom,
        libc::SYS_close,
        libc::SYS_exit,
        libc::SYS_exit_group,
        libc::SYS_rt_sigreturn,
        libc::SYS_futex,
        libc::SYS_clock_gettime,
    ] {
        allow_rule(&mut filters, &[(0, number as u32, false)]);
    }
    filters.push(instruction(0x06, 0, 0, DENY));
    filters
}

/// Lock the isolated vault key-custody helper: zero filesystem access, zero network,
/// zero process creation, non-dumpable, mlock-capable, only pre-connected FD 0 socket.
pub fn lock_vault_custody() -> Result<()> {
    // SAFETY: scalar prctl binding lifetime to parent process.
    if unsafe { libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL, 0, 0, 0) } != 0 {
        return Err("cannot arm vault custody parent-death signal".into());
    }
    crate::no_dumps()?;
    crate::limit(libc::RLIMIT_FSIZE, 0)?;
    crate::limit(libc::RLIMIT_NOFILE, 12)?;
    crate::limit(libc::RLIMIT_AS, 64 * 1024 * 1024)?;
    let pid = std::process::id();
    let directory = std::fs::read_dir("/proc/self/fd").map_err(|e| e.to_string())?;
    let mut saw_sock = false;
    for entry in directory {
        let entry = entry.map_err(|e| e.to_string())?;
        let fd: i32 = entry
            .file_name()
            .to_str()
            .ok_or("invalid FD name")?
            .parse()
            .map_err(|_| "invalid FD")?;
        if fd == 0 {
            // SAFETY: zeroed stat buffer is valid for fstat on fd 0.
            let mut st: libc::stat = unsafe { std::mem::zeroed() };
            // SAFETY: descriptor 0 is listed in /proc/self/fd.
            if unsafe { libc::fstat(0, &mut st) } != 0
                || (st.st_mode & libc::S_IFMT) != libc::S_IFSOCK
            {
                return Err("vault custody requires socket fd 0".into());
            }
            saw_sock = true;
            continue;
        }
        if [1, 2].contains(&fd) {
            // SAFETY: zeroed stat buffer is valid for fstat on stdio descriptors.
            let mut st: libc::stat = unsafe { std::mem::zeroed() };
            // SAFETY: valid writable stat buffer; inspects stdio fd type.
            let rc = unsafe { libc::fstat(fd, &mut st) };
            if rc != 0 || (st.st_mode & libc::S_IFMT) != libc::S_IFCHR {
                return Err(
                    "vault custody stdout/stderr must be character device (/dev/null)".into(),
                );
            }
            continue;
        }
        let target = std::fs::read_link(entry.path()).map_err(|e| e.to_string())?;
        if target != std::path::Path::new(&format!("/proc/{pid}/fd")) {
            return Err("unexpected inherited vault custody descriptor".into());
        }
    }
    if !saw_sock {
        return Err("missing vault custody socket on fd 0".into());
    }
    install(&vault_custody_program())?;
    for (family, kind) in [
        (libc::AF_INET, libc::SOCK_STREAM),
        (libc::AF_INET6, libc::SOCK_STREAM),
        (libc::AF_UNIX, libc::SOCK_STREAM),
    ] {
        // SAFETY: negative seccomp probe; no socket created.
        let value = unsafe { libc::syscall(libc::SYS_socket, family, kind, 0) };
        if !denied(value) {
            if value >= 0 {
                // SAFETY: close unexpectedly created descriptor.
                unsafe {
                    libc::close(value as i32);
                }
            }
            return Err("vault custody socket denial probe failed".into());
        }
    }
    let path = c"/proc/self/status";
    // SAFETY: NUL-terminated fixed path; must be denied by seccomp.
    let fd = unsafe {
        libc::syscall(
            libc::SYS_openat,
            libc::AT_FDCWD,
            path.as_ptr(),
            libc::O_RDONLY,
            0,
        )
    };
    if !denied(fd) {
        if fd >= 0 {
            // SAFETY: close unexpected descriptor.
            unsafe {
                libc::close(fd as i32);
            }
        }
        return Err("vault custody openat denial probe failed".into());
    }
    // SAFETY: executable anonymous mapping probe must be denied by seccomp.
    let exec = unsafe {
        libc::mmap(
            std::ptr::null_mut(),
            4096,
            libc::PROT_READ | libc::PROT_EXEC,
            libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
            -1,
            0,
        )
    };
    if exec != libc::MAP_FAILED
        || std::io::Error::last_os_error().raw_os_error() != Some(libc::EPERM)
    {
        if exec != libc::MAP_FAILED {
            // SAFETY: unmap unexpected allocation.
            unsafe {
                libc::munmap(exec, 4096);
            }
        }
        return Err("vault custody exec-mmap denial probe failed".into());
    }
    Ok(())
}

pub fn lock_broker() -> Result<()> {
    crate::no_dumps()?;
    crate::limit(libc::RLIMIT_FSIZE, 0)?;
    crate::limit(libc::RLIMIT_NOFILE, 16)?;
    crate::limit(libc::RLIMIT_CPU, 1)?;
    crate::limit(libc::RLIMIT_AS, 32 * 1024 * 1024)?;
    let mut filters = vec![
        instruction(0x20, 0, 0, 4),
        instruction(0x15, 1, 0, ARCH),
        instruction(0x06, 0, 0, KILL),
    ];
    for (number, fd) in [(libc::SYS_read, 0), (libc::SYS_write, 1)] {
        allow_rule(&mut filters, &[(0, number as u32, false), (16, fd, false)]);
    }
    for number in [
        libc::SYS_exit,
        libc::SYS_exit_group,
        libc::SYS_rt_sigreturn,
        libc::SYS_futex,
        libc::SYS_brk,
        libc::SYS_munmap,
    ] {
        allow_rule(&mut filters, &[(0, number as u32, false)]);
    }
    filters.push(instruction(0x06, 0, 0, DENY));
    install(&filters)?;
    // SAFETY: fixed negative probe; socket() must be denied post-lock.
    let probe = unsafe { libc::syscall(libc::SYS_socket, libc::AF_UNIX, libc::SOCK_STREAM, 0) };
    if !denied(probe) {
        if probe >= 0 {
            // SAFETY: probe returned an open socket fd owned by this process; close it before returning Err.
            unsafe {
                libc::close(probe as i32);
            }
        }
        return Err("broker socket denial probe failed".into());
    }
    Ok(())
}

fn install(filters: &[libc::sock_filter]) -> Result<()> {
    let status = std::fs::read_to_string("/proc/self/status").map_err(|e| e.to_string())?;
    if !status.lines().any(|line| line == "Threads:\t1") {
        return Err("seccomp installation requires single-threaded process".into());
    }
    let len = u16::try_from(filters.len()).map_err(|_| "seccomp filter too large")?;
    let descriptor = libc::sock_fprog {
        len,
        filter: filters.as_ptr().cast_mut(),
    };
    const SECCOMP_SET_MODE_FILTER: libc::c_uint = 1;
    const SECCOMP_FILTER_FLAG_TSYNC: libc::c_uint = 1;
    // SAFETY: kernel copies a bounded live sock_filter array; single-threaded & TSYNC enforced.
    if unsafe {
        libc::syscall(
            libc::SYS_seccomp,
            SECCOMP_SET_MODE_FILTER,
            SECCOMP_FILTER_FLAG_TSYNC,
            &descriptor,
        )
    } != 0
    {
        return Err("cannot install required seccomp policy".into());
    }
    Ok(())
}

fn denied(value: libc::c_long) -> bool {
    value == -1 && std::io::Error::last_os_error().raw_os_error() == Some(libc::EPERM)
}
fn probes() -> Result<()> {
    // SAFETY: fixed negative tests. No successful syscall is expected; any
    // unexpectedly created descriptor is closed before failing the worker.
    for (family, kind) in [
        (libc::AF_INET, libc::SOCK_STREAM),
        (libc::AF_INET6, libc::SOCK_STREAM),
        (libc::AF_UNIX, libc::SOCK_STREAM),
        (libc::AF_NETLINK, libc::SOCK_RAW),
        (libc::AF_PACKET, libc::SOCK_RAW),
    ] {
        // SAFETY: scalar socket parameters; this attempts no outbound traffic.
        let value = unsafe { libc::syscall(libc::SYS_socket, family, kind, 0) };
        if !denied(value) {
            if value >= 0 {
                // SAFETY: only the unexpectedly created descriptor.
                unsafe {
                    libc::close(value as i32);
                }
            }
            return Err("socket denial probe failed".into());
        }
    }
    let path = c"/fixtures/vmlinuz";
    // SAFETY: NUL-terminated fixed path, no writable output pointer.
    let fd = unsafe {
        libc::syscall(
            libc::SYS_openat,
            libc::AT_FDCWD,
            path.as_ptr(),
            libc::O_RDONLY,
            0,
        )
    };
    if !denied(fd) {
        if fd >= 0 {
            // SAFETY: descriptor was just created here.
            unsafe {
                libc::close(fd as i32);
            }
        }
        return Err("post-lock file opening is not denied".into());
    }
    // SAFETY: scalar denied ioctl on stdout; does not target a host device.
    if !denied(unsafe { libc::syscall(libc::SYS_ioctl, 1, 0xdead_u32, 0) }) {
        return Err("ioctl denial probe failed".into());
    }
    // SAFETY: these scalar prctl/unshare requests are blocked by the filter.
    if !denied(unsafe { libc::syscall(libc::SYS_prctl, libc::PR_SET_DUMPABLE, 1, 0, 0, 0) })
        // SAFETY: namespace creation is a deliberate denial probe, no paths.
        || !denied(unsafe { libc::syscall(libc::SYS_unshare, libc::CLONE_NEWNET) })
    {
        return Err("privilege/namespace denial probe failed".into());
    }
    // SAFETY: RW anonymous allocation is allowed; the address-space limit
    // must reject this request without actually allocating/touching memory.
    let huge = unsafe {
        libc::mmap(
            std::ptr::null_mut(),
            1024 * 1024 * 1024,
            libc::PROT_READ | libc::PROT_WRITE,
            libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
            -1,
            0,
        )
    };
    if huge != libc::MAP_FAILED {
        // SAFETY: only the unexpected allocation from the immediately prior call.
        unsafe {
            libc::munmap(huge, 1024 * 1024 * 1024);
        }
        return Err("address-space resource limit probe failed".into());
    }
    // SAFETY: fixed executable-mapping probe; filter must reject it.
    let executable = unsafe {
        libc::mmap(
            std::ptr::null_mut(),
            4096,
            libc::PROT_READ | libc::PROT_EXEC,
            libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
            -1,
            0,
        )
    };
    if executable != libc::MAP_FAILED
        || std::io::Error::last_os_error().raw_os_error() != Some(libc::EPERM)
    {
        if executable != libc::MAP_FAILED {
            // SAFETY: owned unexpected mapping.
            unsafe {
                libc::munmap(executable, 4096);
            }
        }
        return Err("executable mapping denial probe failed".into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    fn evaluate(number: u32, arch: u32, fd: u32, argument: u32, prot: u32) -> u32 {
        let mut data = [0u32; 16];
        data[0] = number;
        data[1] = arch;
        data[4] = fd;
        data[6] = argument;
        data[8] = prot;
        let program = program(8, 7);
        let mut pc = 0;
        let mut accumulator = 0;
        loop {
            let i = program[pc];
            pc += 1;
            match i.code {
                0x20 => accumulator = data[i.k as usize / 4],
                0x15 => pc += if accumulator == i.k { i.jt } else { i.jf } as usize,
                0x45 => pc += if accumulator & i.k != 0 { i.jt } else { i.jf } as usize,
                0x06 => return i.k,
                _ => panic!("unexpected BPF opcode"),
            }
        }
    }
    #[test]
    fn net_sim_policy_denies_sockets_files_and_other_descriptors() {
        let prog = net_sim_program();
        let eval = |number: u32, arch: u32, fd: u32| -> u32 {
            let mut data = [0u32; 16];
            data[0] = number;
            data[1] = arch;
            data[4] = fd;
            let mut pc = 0;
            let mut acc = 0;
            loop {
                let i = prog[pc];
                pc += 1;
                match i.code {
                    0x20 => acc = data[i.k as usize / 4],
                    0x15 => pc += if acc == i.k { i.jt } else { i.jf } as usize,
                    0x45 => pc += if acc & i.k != 0 { i.jt } else { i.jf } as usize,
                    0x06 => return i.k,
                    _ => panic!("unexpected BPF opcode"),
                }
            }
        };
        assert_eq!(eval(libc::SYS_read as u32, ARCH, 0), ALLOW);
        assert_eq!(eval(libc::SYS_write as u32, ARCH, 0), ALLOW);
        assert_eq!(eval(libc::SYS_write as u32, ARCH, 1), ALLOW);
        assert_eq!(eval(libc::SYS_read as u32, ARCH, 1), DENY);
        assert_eq!(eval(libc::SYS_write as u32, ARCH, 2), DENY);
        for num in [
            libc::SYS_socket,
            libc::SYS_connect,
            libc::SYS_sendto,
            libc::SYS_openat,
            libc::SYS_ioctl,
            libc::SYS_mmap,
            libc::SYS_clone,
            libc::SYS_execve,
        ] {
            assert_eq!(eval(num as u32, ARCH, 0), DENY);
        }
        assert_eq!(eval(libc::SYS_read as u32, 0x40000003, 0), KILL);
    }

    #[test]
    fn worker_io_is_limited_to_controller_and_output_pipes() {
        for fd in [0, 1, 2, 3, 4, 5, 31, 64, u32::MAX] {
            assert_eq!(
                evaluate(libc::SYS_read as u32, ARCH, fd, 0, 0),
                if fd == 0 { ALLOW } else { DENY }
            );
            assert_eq!(
                evaluate(libc::SYS_write as u32, ARCH, fd, 0, 0),
                if fd <= 2 { ALLOW } else { DENY }
            );
        }
    }

    #[test]
    fn syscall_policy_binds_architecture_descriptors_and_requests() {
        assert_eq!(evaluate(libc::SYS_ioctl as u32, ARCH, 8, KVM_RUN, 0), ALLOW);
        assert_eq!(
            evaluate(libc::SYS_ioctl as u32, ARCH, 7, KVM_IRQ_LINE, 0),
            ALLOW
        );
        assert_eq!(evaluate(libc::SYS_ioctl as u32, ARCH, 7, KVM_RUN, 0), DENY);
        assert_eq!(
            evaluate(libc::SYS_ioctl as u32, ARCH, 8, KVM_IRQ_LINE, 0),
            DENY
        );
        for number in [
            libc::SYS_socket,
            libc::SYS_connect,
            libc::SYS_openat,
            libc::SYS_clone,
            libc::SYS_execve,
            libc::SYS_mount,
            libc::SYS_ptrace,
            libc::SYS_kill,
            libc::SYS_prctl,
        ] {
            assert_eq!(evaluate(number as u32, ARCH, 0, 0, 0), DENY);
        }
        assert_eq!(evaluate(libc::SYS_write as u32, 0x40000003, 0, 0, 0), KILL);
        assert_eq!(evaluate(0x40000001, ARCH, 0, 0, 0), DENY);
        assert_eq!(
            evaluate(libc::SYS_mmap as u32, ARCH, 0, 0, libc::PROT_READ as u32),
            ALLOW
        );
        assert_eq!(
            evaluate(libc::SYS_mmap as u32, ARCH, 0, 0, libc::PROT_EXEC as u32),
            DENY
        );
    }

    #[test]
    fn vault_custody_policy_blocks_network_files_exec_and_other_fds() {
        let prog = vault_custody_program();
        let eval = |number: u32, arch: u32, a0: u32, a2: u32, a3: u32, a4: i64| -> u32 {
            let mut data = [0u32; 16];
            data[0] = number;
            data[1] = arch;
            data[4] = a0;
            data[8] = a2;
            data[10] = a3;
            data[12] = a4 as u32;
            data[13] = (a4 >> 32) as u32;
            let mut pc = 0;
            let mut acc = 0;
            loop {
                let i = prog[pc];
                pc += 1;
                match i.code {
                    0x20 => acc = data[i.k as usize / 4],
                    0x15 => pc += if acc == i.k { i.jt } else { i.jf } as usize,
                    0x45 => pc += if acc & i.k != 0 { i.jt } else { i.jf } as usize,
                    0x06 => return i.k,
                    _ => panic!("unexpected BPF opcode"),
                }
            }
        };
        assert_eq!(eval(libc::SYS_read as u32, ARCH, 0, 0, 0, 0), ALLOW);
        assert_eq!(eval(libc::SYS_write as u32, ARCH, 0, 0, 0, 0), ALLOW);
        assert_eq!(eval(libc::SYS_read as u32, ARCH, 1, 0, 0, 0), DENY);
        assert_eq!(eval(libc::SYS_write as u32, ARCH, 1, 0, 0, 0), DENY);
        let anon_priv = (libc::MAP_PRIVATE | libc::MAP_ANONYMOUS) as u32;
        assert_eq!(
            eval(
                libc::SYS_mmap as u32,
                ARCH,
                0,
                libc::PROT_READ as u32,
                anon_priv,
                -1
            ),
            ALLOW
        );
        // Reject PROT_EXEC, MAP_SHARED, and file-backed mmap (fd != -1).
        assert_eq!(
            eval(
                libc::SYS_mmap as u32,
                ARCH,
                0,
                libc::PROT_EXEC as u32,
                anon_priv,
                -1
            ),
            DENY
        );
        assert_eq!(
            eval(
                libc::SYS_mmap as u32,
                ARCH,
                0,
                libc::PROT_READ as u32,
                libc::MAP_SHARED as u32,
                -1
            ),
            DENY
        );
        assert_eq!(
            eval(
                libc::SYS_mmap as u32,
                ARCH,
                0,
                libc::PROT_READ as u32,
                anon_priv,
                1
            ),
            DENY
        );
        // Allow dump-exclusion/fork-wipe madvise; block MADV_DODUMP.
        assert_eq!(
            eval(
                libc::SYS_madvise as u32,
                ARCH,
                0,
                libc::MADV_DONTDUMP as u32,
                0,
                0
            ),
            ALLOW
        );
        assert_eq!(
            eval(
                libc::SYS_madvise as u32,
                ARCH,
                0,
                libc::MADV_WIPEONFORK as u32,
                0,
                0
            ),
            ALLOW
        );
        assert_eq!(
            eval(
                libc::SYS_madvise as u32,
                ARCH,
                0,
                libc::MADV_DODUMP as u32,
                0,
                0
            ),
            DENY
        );
        for num in [
            libc::SYS_socket,
            libc::SYS_connect,
            libc::SYS_openat,
            libc::SYS_execve,
            libc::SYS_clone,
            libc::SYS_ioctl,
            libc::SYS_ptrace,
        ] {
            assert_eq!(eval(num as u32, ARCH, 0, 0, 0, 0), DENY);
        }
        assert_eq!(eval(libc::SYS_read as u32, 0x40000003, 0, 0, 0, 0), KILL);

        // Egress sendto on FD 3 must require NULL dest_addr and 0 addrlen.
        let eprog = egress_program();
        let eval_e = |number: u32, fd: u32, addr: u64, addrlen: u64| -> u32 {
            let mut data = [0u32; 16];
            data[0] = number;
            data[1] = ARCH;
            data[4] = fd;
            data[12] = addr as u32;
            data[13] = (addr >> 32) as u32;
            data[14] = addrlen as u32;
            data[15] = (addrlen >> 32) as u32;
            let mut pc = 0;
            let mut acc = 0;
            loop {
                let i = eprog[pc];
                pc += 1;
                match i.code {
                    0x20 => acc = data[i.k as usize / 4],
                    0x15 => pc += if acc == i.k { i.jt } else { i.jf } as usize,
                    0x45 => pc += if acc & i.k != 0 { i.jt } else { i.jf } as usize,
                    0x06 => return i.k,
                    _ => panic!("unexpected BPF opcode"),
                }
            }
        };
        assert_eq!(eval_e(libc::SYS_sendto as u32, 3, 0, 0), ALLOW);
        assert_eq!(eval_e(libc::SYS_sendto as u32, 3, 0x1000, 16), DENY);
        assert_eq!(eval_e(libc::SYS_sendto as u32, 3, 0, 16), DENY);
    }
}
