// Guest PID 1. Diagnostics, disposable files and private apps use separate input policies.
#define _GNU_SOURCE
#include <errno.h>
#include <linux/fs.h>
#include <sys/ioctl.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/reboot.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define require(ok) check((ok), __LINE__)
static void check(int ok, int line) {
    if (!ok) {
        printf("A4 ERROR %d %d\n", line, errno);
        reboot(RB_AUTOBOOT);
        _exit(1);
    }
}
static void event(unsigned seq, const char *name, long value) {
    struct timespec t;
    require(clock_gettime(CLOCK_MONOTONIC, &t) == 0);
    printf("A4 %u %ld %s %ld\n", seq, t.tv_sec * 1000000L + t.tv_nsec / 1000, name, value);
}
static void verify_at(int directory, const char *path, const char *expected) {
    char buf[64];
    int fd = openat(directory, path, O_RDONLY | O_NOFOLLOW);
    require(fd >= 0);
    ssize_t n = read(fd, buf, sizeof buf);
    require(n >= 0 && (size_t)n == strlen(expected) && !memcmp(buf, expected, (size_t)n));
    require(close(fd) == 0);
}
static void verify(const char *path, const char *expected) {
    verify_at(AT_FDCWD, path, expected);
}
static void checkpoint(pid_t pid) {
    int status;
    require(waitpid(pid, &status, WUNTRACED) == pid);
    require(WIFSTOPPED(status) && WSTOPSIG(status) == SIGSTOP);
}
#include "root.h"
#include "net.h"
#include "display.h"
#include "sample.h"

static void apply_identity(void) {
    static const char hex[] = "0123456789abcdef";
    unsigned char id[28] = {0};
    require(inl(0x518) == sizeof id);
    insl(0x51c, id, sizeof id / 4);
    require(!memcmp(id, "ID1\0", 4));
    char mid[34];
    for (unsigned i = 0; i < 16; ++i) {
        mid[i * 2] = hex[id[4 + i] >> 4];
        mid[i * 2 + 1] = hex[id[4 + i] & 0xf];
    }
    mid[32] = '\n';
    mid[33] = '\0';
    char host[20] = "vm-";
    for (unsigned i = 0; i < 8; ++i) {
        host[3 + i * 2] = hex[id[20 + i] >> 4];
        host[3 + i * 2 + 1] = hex[id[20 + i] & 0xf];
    }
    host[19] = '\0';
    char host_line[21];
    memcpy(host_line, host, 19);
    host_line[19] = '\n';
    host_line[20] = '\0';
    char hosts_line[48];
    int hlen = snprintf(hosts_line, sizeof hosts_line, "127.0.0.1 localhost %s\n", host);
    require(hlen == 40);
    require(sethostname(host, 19) == 0 && setdomainname("", 0) == 0);
    write_file_mode("/etc/machine-id", O_CREAT | O_EXCL, 0444, mid, 0);
    write_file_mode("/etc/hostname", O_CREAT | O_EXCL, 0444, host_line, 0);
    write_file_mode("/etc/hosts", O_CREAT | O_EXCL, 0444, hosts_line, 0);
    char current[32] = {0};
    require(gethostname(current, sizeof current) == 0 && !strcmp(current, host));
    verify("/etc/machine-id", mid);
    verify("/etc/hostname", host_line);
    verify("/etc/hosts", hosts_line);
    outsl(0x51c, id, sizeof id / 4);
    explicit_bzero(id, sizeof id);
    explicit_bzero(mid, sizeof mid);
    explicit_bzero(host, sizeof host);
    explicit_bzero(host_line, sizeof host_line);
    explicit_bzero(hosts_line, sizeof hosts_line);
}

int main(void) {
    if (getpid() != 1) return 1;
    setbuf(stdout, NULL);
    int lower, upper;
    int devices = isolated_root(&lower, &upper);
    char release[1024] = {0};
    int fd = open("/usr/lib/os-release", O_RDONLY);
    require(fd >= 0 && read(fd, release, sizeof release - 1) > 0 && close(fd) == 0);
    require(strstr(release, "ID=ubuntu\n") && strstr(release, "VERSION_ID=\"26.04\""));
    event(1, "ubuntu", 2604);
    require(ioperm(0x518, 8, 1) == 0);
    apply_identity();
    configure_mock_net();
    unsigned size = inl(0x518);
    if (size != 0) {
        run_sample(devices, lower, upper, size);
        reboot(RB_AUTOBOOT);
        return 1;
    }
    require(close(upper) == 0);
    require(ioperm(0x518, 8, 0) == 0);
    pid_t child = fork();
    require(child >= 0);
    if (!child) {
        if (close(lower) || close(devices)) _exit(121);
        if (setgid(65534) || setuid(65534)) _exit(125);
        if (access("/tmp", W_OK) || !access("/etc/session", W_OK) || !access("/etc/machine-id", W_OK) ||
            !access("/proc/1/status", F_OK) || !access("/dev/vda", F_OK))
            _exit(124);
        if (access("/usr/bin/dash", X_OK)) _exit(123);
        if (access("/probe.sh", R_OK)) _exit(122);
        execl("/usr/bin/dash", "dash", "/probe.sh", (char *)NULL);
        _exit(126);
    }
    checkpoint(child);
    char path[64];
    snprintf(path, sizeof path, "/proc/%d/comm", child);
    verify(path, "dash\n");
    event(2, "dash", child);
    verify("/tmp/probe", "alpha");
    event(3, "create", 5);
    require(kill(child, SIGCONT) == 0);
    checkpoint(child);
    verify("/tmp/probe", "alphabeta");
    event(4, "append", 9);
    sync();
    require(kill(child, SIGCONT) == 0);
    checkpoint(child);
    verify("/tmp/receipt", "SYNTHETIC");
    event(5, "decoy", 1);
    require(kill(child, SIGCONT) == 0);
    int status;
    struct rusage usage;
    require(wait4(child, &status, 0, &usage) == child && WIFEXITED(status) && !WEXITSTATUS(status));
    event(6, "exit", child);
    event(7, "rss_kib", usage.ru_maxrss);
    require(unlink("/tmp/probe") == 0 && unlink("/tmp/receipt") == 0);
    event(8, "unlink", 2);
    int sock = socket(AF_INET, SOCK_STREAM, 0);
    require(sock == -1 && (errno == ENOSYS || errno == EAFNOSUPPORT));
    event(9, "socket_errno", errno);
    check_root(lower);
    event(10, "end", 10);
    display(devices);
    require(close(devices) == 0);
    reboot(RB_AUTOBOOT);
    return 1;
}
