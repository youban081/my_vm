// Compiled into the guest only. PID 1 receives bytes once, after root setup.
#include <dirent.h>
#include <grp.h>
#include <sys/prctl.h>
#include <sys/ptrace.h>
#include <sys/syscall.h>
#include <sys/sysmacros.h>
#include <sys/user.h>
#include "seccomp.h"
#include "app.h"
#ifdef GUI
#include "gui.h"
#ifdef WINE
#include "wine.h"
#endif
#endif

static void limit_sample(int resource, unsigned long amount) {
    struct rlimit bound = {.rlim_cur=amount, .rlim_max=amount};
    if (setrlimit(resource, &bound)) _exit(125);
}

#ifndef GUI
static int temporary_entries(void) {
    DIR *dir = opendir("/tmp");
    require(dir != NULL);
    int count = 0;
    errno = 0;
    struct dirent *item;
    while ((item = readdir(dir)) != NULL) {
        if (strcmp(item->d_name, ".") && strcmp(item->d_name, "..") && count < 32) ++count;
    }
    require(errno == 0 && closedir(dir) == 0);
    return count;
}

#endif
static int is_pid1_etc_file(const char *name) {
    return !strcmp(name, "machine-id") || !strcmp(name, "hostname") ||
           !strcmp(name, "hosts") || !strcmp(name, "resolv.conf") ||
           !strcmp(name, "nsswitch.conf");
}

static void scan_decoy_copy(int dirfd, const char *name, unsigned *decoy_flag) {
    if (*decoy_flag & 1U) return;
    int fd = openat(dirfd, name, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    if (fd < 0) return;
    char buf[4096];
    ssize_t n = read(fd, buf, sizeof buf);
    (void)close(fd);
    if (n >= 9 && memmem(buf, (size_t)n, "SYNTHETIC", 9) != NULL) {
        *decoy_flag |= 1U;
    }
}

static void audit_upper_dir(int dirfd, unsigned depth, int in_etc, int is_app,
                            unsigned *writes, unsigned *deletes, unsigned *decoy_flag) {
    int dupfd = fcntl(dirfd, F_DUPFD_CLOEXEC, 3);
    if (dupfd < 0) return;
    DIR *dir = fdopendir(dupfd);
    if (!dir) {
        (void)close(dupfd);
        return;
    }
    rewinddir(dir);
    struct dirent *item;
    while ((item = readdir(dir)) != NULL && (*writes + *deletes) < 256U) {
        const char *name = item->d_name;
        if (!strcmp(name, ".") || !strcmp(name, "..")) continue;
        if (depth == 0 && !strcmp(name, "sample")) continue;
        if (depth == 0 && is_app && !strcmp(name, "home")) continue;
        if (in_etc && depth == 1 && is_pid1_etc_file(name)) continue;

        struct stat st;
        if (fstatat(dirfd, name, &st, AT_SYMLINK_NOFOLLOW) != 0) continue;

        // OverlayFS represents deleted lower files as 0:0 character devices (whiteouts).
        if (S_ISCHR(st.st_mode) && major(st.st_rdev) == 0 && minor(st.st_rdev) == 0) {
            if (*deletes < 256U) ++(*deletes);
            if (depth == 0 && !strcmp(name, "decoy")) *decoy_flag |= 2U;
            continue;
        }
        if (depth == 0 && !strcmp(name, "decoy")) {
            *decoy_flag |= 2U;
        }
        if (S_ISDIR(st.st_mode)) {
            int sub_etc = (depth == 0 && !strcmp(name, "etc"));
            if (!sub_etc && !(depth == 0 && !strcmp(name, "tmp"))) {
                if (*writes < 256U) ++(*writes);
            }
            if (depth < 4U) {
                int sub = openat(dirfd, name, O_DIRECTORY | O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
                if (sub >= 0) {
                    audit_upper_dir(sub, depth + 1U, sub_etc, is_app, writes, deletes, decoy_flag);
                    (void)close(sub);
                }
            }
            continue;
        }
        if (*writes < 256U) ++(*writes);
        if (S_ISREG(st.st_mode) && st.st_size >= 9 && st.st_size <= 4096) {
            scan_decoy_copy(dirfd, name, decoy_flag);
        }
    }
    (void)closedir(dir);
}

struct trace_stats {
    unsigned spawns;
    unsigned execs;
    unsigned file_ops;
    unsigned net_ops;
};

static void classify_syscall(const struct user_regs_struct *r, struct trace_stats *st) {
    unsigned long nr = r->orig_rax;
    switch (nr) {
        case SYS_execve:
        case SYS_execveat:
            if (st->execs < 256U) ++st->execs;
            break;
        case SYS_open:
            if ((r->rsi & (O_WRONLY | O_RDWR | O_CREAT | O_TRUNC)) && st->file_ops < 1024U)
                ++st->file_ops;
            break;
        case SYS_openat:
            if ((r->rdx & (O_WRONLY | O_RDWR | O_CREAT | O_TRUNC)) && st->file_ops < 1024U)
                ++st->file_ops;
            break;
        case SYS_creat:
        case SYS_unlink:
        case SYS_unlinkat:
        case SYS_rename:
        case SYS_renameat:
        case SYS_renameat2:
        case SYS_mkdir:
        case SYS_mkdirat:
        case SYS_rmdir:
        case SYS_chmod:
        case SYS_fchmodat:
        case SYS_symlink:
        case SYS_symlinkat:
        case SYS_link:
        case SYS_linkat:
            if (st->file_ops < 1024U) ++st->file_ops;
            break;
        case SYS_socket:
        case SYS_connect:
        case SYS_sendto:
        case SYS_bind:
        case SYS_listen:
            if (st->net_ops < 1024U) ++st->net_ops;
            break;
        default:
            break;
    }
}

static void trace_sample(pid_t child, int *out_status, struct rusage *out_usage, struct trace_stats *st) {
    struct { pid_t pid; int in_sys; } slots[16] = {0};
    int status = 0;
    require(wait4(child, &status, 0, out_usage) == child);
    if (!WIFSTOPPED(status)) {
        *out_status = status;
        return;
    }
    slots[0].pid = child;
    const unsigned long opts = PTRACE_O_TRACESYSGOOD | PTRACE_O_TRACEFORK |
                               PTRACE_O_TRACEVFORK | PTRACE_O_TRACECLONE |
                               PTRACE_O_TRACEEXEC | PTRACE_O_EXITKILL;
    require(ptrace(PTRACE_SETOPTIONS, child, 0, opts) == 0);
    require(ptrace(PTRACE_SYSCALL, child, 0, 0) == 0);

    unsigned total_sys = 0;
    for (;;) {
        struct rusage ru = {0};
        pid_t wpid = wait4(-1, &status, __WALL, &ru);
        if (wpid < 0) {
            if (errno == EINTR) continue;
            require(0);
        }
        if (WIFEXITED(status) || WIFSIGNALED(status)) {
            for (unsigned i = 0; i < 16U; ++i) {
                if (slots[i].pid == wpid) {
                    slots[i].pid = 0;
                    slots[i].in_sys = 0;
                }
            }
            if (wpid == child) {
                *out_status = status;
                *out_usage = ru;
                return;
            }
            continue;
        }
        if (!WIFSTOPPED(status)) continue;
        int sig = WSTOPSIG(status);
        unsigned ev = (unsigned)status >> 16;
        int idx = -1;
        for (unsigned i = 0; i < 16U; ++i) {
            if (slots[i].pid == wpid) { idx = (int)i; break; }
        }
        if (idx < 0) {
            for (unsigned i = 0; i < 16U; ++i) {
                if (slots[i].pid == 0) {
                    slots[i].pid = wpid;
                    slots[i].in_sys = 0;
                    idx = (int)i;
                    break;
                }
            }
            // Suppress initial attach SIGSTOP for newly cloned tracee.
            if (sig == SIGSTOP) sig = 0;
        }
        enum __ptrace_request req = (total_sys < 20000U) ? PTRACE_SYSCALL : PTRACE_CONT;
        if (sig == (SIGTRAP | 0x80)) {
            if (idx >= 0) {
                slots[idx].in_sys = !slots[idx].in_sys;
                if (slots[idx].in_sys) {
                    struct user_regs_struct regs;
                    if (ptrace(PTRACE_GETREGS, wpid, 0, &regs) == 0) {
                        classify_syscall(&regs, st);
                        ++total_sys;
                    }
                }
            }
            (void)ptrace(req, wpid, 0, 0);
        } else if (sig == SIGTRAP && ev != 0U) {
            if ((ev == PTRACE_EVENT_FORK || ev == PTRACE_EVENT_VFORK || ev == PTRACE_EVENT_CLONE) &&
                st->spawns < 256U) {
                ++st->spawns;
            }
            (void)ptrace(req, wpid, 0, 0);
        } else {
            (void)ptrace(req, wpid, 0, (void *)(long)sig);
        }
    }
}

static void run_sample(int devices, int lower, int upper, unsigned size) {
    alignas(4096) static unsigned char payload[
#ifdef WOW
100663304
#elif defined(WINE)
7340040
#elif defined(GUI)
1048576
#else
65536 + OUTPUT_MAX - 8192U
#endif
];
    require(size <= sizeof payload && size >= 10);
#if defined(GUI) && !defined(WINE)
    require(mount("tmpfs","/run","tmpfs",MS_NOSUID|MS_NODEV,"size=2m,mode=755")==0);
#define SAMPLE_PATH "/run/sample"
#else
#define SAMPLE_PATH "/sample"
#endif
#ifdef WINE
    transfer_init();
#endif
    receive_words(payload,size);
#ifdef WINE
#ifdef WOW
    require(size>=72 && !memcmp(payload,"WIN2",4));
    unsigned exe_len=word(payload+4);
    require(exe_len>=64 && exe_len<=33554432U && size>=8+exe_len && size-8-exe_len<=STATE_MAX);
    unsigned pe=word(payload+8+60);
    require(!memcmp(payload+8,"MZ",2) && pe>=64 && pe<=exe_len-26);
    require((payload[8+pe+22]&2)!=0 && (payload[8+pe+23]&32)==0);
    int is64=!memcmp(payload+8+pe,"PE\0\0\x64\x86",6) && payload[8+pe+24]==11 && payload[8+pe+25]==2;
    int is32=!memcmp(payload+8+pe,"PE\0\0\x4c\x01",6) && payload[8+pe+24]==11 && payload[8+pe+25]==1;
    require(is64 || is32);
    long wine_kind=is32 ? 4 : 3;
#else
    require(size>=72 && !memcmp(payload,"WIN1",4));
    unsigned exe_len=word(payload+4);
    require(exe_len>=64 && exe_len<=2097152 && size>=8+exe_len);
    unsigned pe=word(payload+8+60);
    require(!memcmp(payload+8,"MZ",2) && pe>=64 && pe<=exe_len-26 &&
            !memcmp(payload+8+pe,"PE\0\0\x64\x86",6) && payload[8+pe+24]==11 && payload[8+pe+25]==2);
    long wine_kind=3;
#endif
    transfer_words(payload,size,RETURN_WORDS);
    unsigned profile=inl(0x518);
    int input=-1,output=-1;
    alignas(4096) static unsigned char launch[4104];
    require(profile>=8 && profile<=sizeof launch);
#ifdef WOW
    restore_app(launch,profile,&input,&output,payload,8+exe_len,size-8-exe_len);
    wine_setup(devices,payload,payload+8,exe_len);
#else
    restore_app(launch,profile,&input,&output,payload+8+exe_len,size-8-exe_len);
    wine_setup(devices,payload+8,exe_len);
#endif
#else
    int shell = !memcmp(payload, "#!/bin/sh\n", 10);
    require(shell || (size >= 64 && !memcmp(payload, "\x7f" "ELF\2\1\1", 7)));
    int file = open(SAMPLE_PATH, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, 0555);
    require(file >= 0 && write(file, payload, size) == (ssize_t)size);
    require(fsync(file) == 0 && close(file) == 0);
    explicit_bzero(payload, (size+3U)&~3U);
    file = open(SAMPLE_PATH, O_RDONLY | O_NOFOLLOW);
    require(file >= 0 && read(file, payload, size) == (ssize_t)size && close(file) == 0);
    outsl(0x51c, payload, (size+3)/4);
    unsigned profile=inl(0x518);
    int input=-1, output=-1;
    if (profile) restore_app(payload,profile,&input,&output);
#endif
    require(ioperm(0x518, 8, 0) == 0);
#ifdef GUI
    require(profile!=0);
    gui_setup();
#endif
#ifdef WOW
    unsigned seam=(8U+exe_len)&~4095U;
    unsigned seam_end=(8U+exe_len+4095U)&~4095U;
    if(seam_end>size)seam_end=size;
    if(seam_end>seam)explicit_bzero(payload+seam,seam_end-seam);
    if(size&4095U)explicit_bzero(payload+(size&~4095U),size&4095U);
    explicit_bzero(launch,profile);
    require(madvise(payload,size & ~4095U,MADV_DONTNEED)==0);
    event(2,"kind",wine_kind);
#elif defined(WINE)
    explicit_bzero(payload, size > profile ? size : profile);
    explicit_bzero(launch, profile);
    require(madvise(payload,size & ~4095U,MADV_DONTNEED)==0);
    event(2,"kind",wine_kind);
#else
    explicit_bzero(payload, size > profile ? size : profile);
    event(2, "kind", shell ? 1 : 2);
#endif
    event(3, "bytes", size);
    if (!profile) input=output=openat(devices, "null", O_RDWR | O_CLOEXEC);
    require(input >= 3 && output >= 3 && close(devices) == 0 && close(lower) == 0);
    int exec_pipe[2];
    require(pipe2(exec_pipe, O_CLOEXEC) == 0);
    pid_t child = fork();
    require(child >= 0);
    if (!child) {
        // Keep the serial event channel and all privileged FDs out of the child.
        if (close(exec_pipe[0]) || close(upper)) _exit(125);
        int streams[3];
        for (int i = 0; i < 3; ++i) {
            streams[i] = dup2(i ? output : input, i);
            if (streams[i] != i) _exit(125);
        }
        if (close(input) || (profile && close(output)) || chdir(profile ? APP_HOME : "/tmp")) _exit(125);
#ifdef WINE
        limit_sample(RLIMIT_AS, 1UL<<45);
#ifdef WOW
        limit_sample(RLIMIT_FSIZE, 64*1024*1024);
        limit_sample(RLIMIT_CORE, 0);
        limit_sample(RLIMIT_CPU, 120);
#else
        limit_sample(RLIMIT_FSIZE, 12*1024*1024);
        limit_sample(RLIMIT_CORE, 0);
        limit_sample(RLIMIT_CPU, 40);
#endif
        limit_sample(RLIMIT_NOFILE, 1024);
        limit_sample(RLIMIT_NPROC, 128);
#else
        limit_sample(RLIMIT_AS,
#ifdef GUI
80*1024*1024
#else
8*1024*1024
#endif
);
        limit_sample(RLIMIT_FSIZE,
#ifdef GUI
131072
#else
OUTPUT_MAX > 96U*1024 ? OUTPUT_MAX : 96U*1024
#endif
);
        limit_sample(RLIMIT_CORE, 0);
        limit_sample(RLIMIT_CPU,
#ifdef GUI
10
#else
2
#endif
);
        limit_sample(RLIMIT_NOFILE, 32);
        limit_sample(RLIMIT_NPROC, 8);
#endif
        if (setgroups(0, NULL) || setgid(65534) || setuid(65534) ||
            prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0)) _exit(125);
        if (profile) umask(0077);
#ifdef WINE
        guest_seccomp_lock();
        if(write(exec_pipe[1],"R",1)!=1 || close(exec_pipe[1]))_exit(125);
        wine_run();
#else
        char *const env[] = {"PATH=/usr/bin", profile ? "HOME=" APP_HOME : "HOME=/tmp", "LANG=C", "TZ=UTC",
#ifdef GUI
"DISPLAY=:0","XFILESEARCHPATH=/usr/share/X11/app-defaults/%N",
#endif
NULL};
        char *const sh_args[] = {"dash", SAMPLE_PATH, NULL};
        char *const elf_args[] = {SAMPLE_PATH, NULL};
        if (!profile && ptrace(PTRACE_TRACEME, 0, NULL, NULL) != 0) _exit(125);
        guest_seccomp_lock();
        if (write(exec_pipe[1], "R", 1) != 1) _exit(125);
        execve(shell ? "/usr/bin/dash" : SAMPLE_PATH, shell ? sh_args : elf_args, env);
        for (int i = 0; i < 3; ++i) close(streams[i]);
        if (write(exec_pipe[1], "E", 1) != 1) _exit(125);
        _exit(126);
#endif
    }
    require(close(input)==0 && close(exec_pipe[1])==0);
    char ack;
    require(read(exec_pipe[0], &ack, 1)==1 && ack=='R');
    require(read(exec_pipe[0], &ack, 1)==0 && close(exec_pipe[0])==0);
    event(4, "pid", child);
    int status = 0;
    struct rusage usage = {0};
    struct trace_stats trace = {0};
    if (!profile) {
        trace_sample(child, &status, &usage, &trace);
    } else {
        #ifdef GUI
        require(gui_wait(child,&status,&usage)==0);
        #else
        require(wait4(child, &status, 0, &usage)==child);
        #endif
    }
    // PID 1 of this single-use guest reaps any remaining descendants.
    unsigned reaped = 0;
    require(kill(-1, SIGKILL)==0 || errno==ESRCH);
    while (waitpid(-1, NULL, 0)>0) {
        if (reaped < 64U) ++reaped;
    }
    require(errno == ECHILD);
    require(WIFEXITED(status) || WIFSIGNALED(status));
    event(5, "status", WIFEXITED(status) ? WEXITSTATUS(status) : 256+WTERMSIG(status));
    event(6, "rss_kib", usage.ru_maxrss);
    event(7, "user_us", usage.ru_utime.tv_sec*1000000L + usage.ru_utime.tv_usec);
    event(8, "sys_us", usage.ru_stime.tv_sec*1000000L + usage.ru_stime.tv_usec);
    event(9, "entries",
#ifdef GUI
0
#else
temporary_entries()
#endif
);
    unsigned fs_writes = 0, fs_deletes = 0, decoy_flag = 0;
    audit_upper_dir(upper, 0, 0, profile != 0, &fs_writes, &fs_deletes, &decoy_flag);
    require(close(upper) == 0);
    event(10, "fs_writes", (long)fs_writes);
    event(11, "fs_deletes", (long)fs_deletes);
    event(12, "decoy_flag", (long)decoy_flag);
    event(13, "reaped", (long)reaped);
    event(14, "spawns", (long)trace.spawns);
    event(15, "execs", (long)trace.execs);
    event(16, "file_ops", (long)trace.file_ops);
    event(17, "net_ops", (long)trace.net_ops);
    int root = open("/", O_RDONLY | O_DIRECTORY);
    require(root >= 0 && syncfs(root) == 0 && close(root) == 0);
    if (profile) collect_app(payload,output,WIFEXITED(status) && WEXITSTATUS(status)==0);
    event(18, "end", 18);
}
