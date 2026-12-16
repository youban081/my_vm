// Guest-side seccomp-BPF for untrusted child processes.
// Blocks 32-bit Linux int 0x80 (AUDIT_ARCH_I386 — except syscall 243
// __NR_ia32_set_thread_area required by Wine 10 ntdll.so::alloc_fs_sel in WOW),
// x32 ABI, and dangerous kernel attack-surface syscalls.
#include <linux/audit.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <stddef.h>

static void guest_seccomp_install(int allow_wow_ia32) {
    static const unsigned denied[] = {
        SYS_ptrace,
        SYS_mount,
        SYS_umount2,
        SYS_pivot_root,
        SYS_chroot,
        SYS_unshare,
        SYS_setns,
        SYS_bpf,
        SYS_io_uring_setup,
        SYS_io_uring_enter,
        SYS_io_uring_register,
        SYS_userfaultfd,
        SYS_perf_event_open,
        SYS_kexec_load,
        SYS_kexec_file_load,
        SYS_init_module,
        SYS_finit_module,
        SYS_delete_module,
        SYS_reboot,
        SYS_swapon,
        SYS_swapoff,
        SYS_keyctl,
        SYS_add_key,
        SYS_request_key,
        SYS_modify_ldt,
        SYS_ioperm,
        SYS_iopl,
        SYS_open_by_handle_at,
        SYS_name_to_handle_at,
        SYS_personality,
        SYS_syslog,
        SYS_acct,
        SYS_quotactl,
        SYS_pidfd_getfd,
        SYS_move_mount,
        SYS_open_tree,
        SYS_fsopen,
        SYS_fsconfig,
        SYS_fsmount,
        SYS_fspick,
#ifndef WINE
        SYS_process_vm_readv,
        SYS_process_vm_writev,
#endif
    };
    const unsigned count = (unsigned)(sizeof denied / sizeof denied[0]);
    _Static_assert((sizeof denied / sizeof denied[0]) + 16U <= 64U, "seccomp filter overflow");
    struct sock_filter filter[64];
    unsigned n = 0;
    // 1. Require x86-64 native syscall ABI; kill AUDIT_ARCH_I386 (int 0x80).
    //    In WOW mode for Wine children, allow ONLY ia32 syscall 243 (__NR_ia32_set_thread_area)
    //    used once by Wine 10 x86_64-unix/ntdll.so::alloc_fs_sel for Win32 TEB.
    filter[n++] = (struct sock_filter)BPF_STMT(BPF_LD | BPF_W | BPF_ABS, (unsigned)offsetof(struct seccomp_data, arch));
    if (allow_wow_ia32) {
        filter[n++] = (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, AUDIT_ARCH_X86_64, 5, 0);
        filter[n++] = (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, AUDIT_ARCH_I386, 0, 3);
        filter[n++] = (struct sock_filter)BPF_STMT(BPF_LD | BPF_W | BPF_ABS, (unsigned)offsetof(struct seccomp_data, nr));
        filter[n++] = (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 243U, 0, 1);
        filter[n++] = (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW);
        filter[n++] = (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS);
    } else {
        filter[n++] = (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, AUDIT_ARCH_X86_64, 1, 0);
        filter[n++] = (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS);
    }
    // 2. Load syscall number and kill x32 ABI bit (0x40000000).
    filter[n++] = (struct sock_filter)BPF_STMT(BPF_LD | BPF_W | BPF_ABS, (unsigned)offsetof(struct seccomp_data, nr));
    filter[n++] = (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JGE | BPF_K, 0x40000000U, 0, 1);
    filter[n++] = (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS);
    // 3. Deny kernel attack-surface syscalls with EPERM.
    for (unsigned i = 0; i < count; ++i) {
        unsigned remaining = count - i;
        filter[n++] = (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, denied[i], (unsigned char)remaining, 0);
    }
    filter[n++] = (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW);
    filter[n++] = (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | (EPERM & SECCOMP_RET_DATA));
    struct sock_fprog prog = { .len = (unsigned short)n, .filter = filter };
    if (prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &prog, 0, 0) != 0) {
#ifdef GUI
        _exit(125);
#else
        // Offline vmlinuz-disk compiles out CONFIG_NET (hence SECCOMP_FILTER).
        // Permit EINVAL only when socket() confirms CONFIG_NET=n (ENOSYS).
        if (errno != EINVAL) _exit(125);
        int probe = socket(AF_INET, SOCK_STREAM, 0);
        if (probe >= 0) { (void)close(probe); _exit(125); }
        if (errno != ENOSYS) _exit(125);
#endif
    }
}

static void guest_seccomp_lock(void) {
#ifdef WOW
    guest_seccomp_install(1);
#else
    guest_seccomp_install(0);
#endif
}

#ifdef GUI
static void xvfb_seccomp_lock(void) {
    guest_seccomp_install(0);
}
#endif
