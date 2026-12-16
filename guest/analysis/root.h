// PID 1 pins the initial filesystem as a read-only lower layer. No old
// directory or disk descriptors are passed to the unprivileged process.
#include <sys/stat.h>
#include <sys/statfs.h>
#include <linux/magic.h>

static void absent(const char *path) {
    require(access(path, F_OK) == -1 && errno == ENOENT);
}

static int isolated_root(int *lower, int *upper) {
    const unsigned long ro = MS_RDONLY | MS_NOSUID | MS_NODEV;
    require(mount("/", "/lower", NULL, MS_BIND, NULL) == 0);
    require(mount(NULL, "/lower", NULL, MS_REMOUNT | MS_BIND | ro, NULL) == 0);
    *lower = open("/lower", O_DIRECTORY | O_RDONLY | O_CLOEXEC);
    require(*lower >= 0);
    require(openat(*lower, "etc/session", O_WRONLY) == -1 && errno == EROFS);
    require(mount("devtmpfs", "/dev", "devtmpfs", MS_NOSUID | MS_NOEXEC, NULL) == 0);
    int devices = open("/dev", O_DIRECTORY | O_RDONLY | O_CLOEXEC);
    require(devices >= 0);
    require(mount("/dev/vda", "/state", "ext2", MS_NOATIME | MS_NOSUID | MS_NODEV, "errors=remount-ro") == 0);
    require(mkdir("/state/upper", 0755) == 0 && mkdir("/state/work", 0700) == 0);
    *upper = open("/state/upper", O_DIRECTORY | O_RDONLY | O_CLOEXEC);
    require(*upper >= 0);
    require(mount("overlay", "/merged", "overlay", MS_NOSUID | MS_NODEV | MS_NOATIME,
                  "lowerdir=/lower,upperdir=/state/upper,workdir=/state/work,index=off") == 0);
    require(chdir("/merged") == 0 && mount(".", "/", NULL, MS_MOVE, NULL) == 0);
    require(chroot(".") == 0 && chdir("/") == 0);
    require(mount("proc", "/proc", "proc", ro | MS_NOEXEC, "hidepid=2") == 0);
    struct statfs fs;
    require(statfs("/", &fs) == 0 && fs.f_type == OVERLAYFS_SUPER_MAGIC);
    absent("/dev/vda");
    absent("/dev/fb0");
    absent("/dev/dri");
    absent("/dev/snd");
    absent("/dev/bus");
    absent("/dev/video0");
    absent("/dev/hidraw0");
    absent("/dev/input");
    absent("/state/upper");
    absent("/lower/init");
    absent("/etc/machine-id");
    absent("/etc/hostname");
    absent("/etc/hosts");
    absent("/etc/resolv.conf");
    absent("/tmp/probe");
    absent("/home/note");
    absent("/var/moved");
    verify("/etc/session", "pristine");
    verify("/decoy", "SYNTHETIC\n");
    return devices;
}

static void write_file_mode(const char *path, int flags, mode_t mode, const char *text, int do_sync) {
    int fd = open(path, O_WRONLY | O_NOFOLLOW | flags, mode);
    require(fd >= 0 && write(fd, text, strlen(text)) == (ssize_t)strlen(text));
    require((!do_sync || fsync(fd) == 0) && close(fd) == 0);
}

static void write_file(const char *path, int flags, const char *text) {
    write_file_mode(path, flags, 0600, text, 1);
}

static void check_root(int lower) {
    write_file("/etc/session", O_APPEND, "-private");
    verify("/etc/session", "pristine-private");
    write_file("/home/note", O_CREAT | O_EXCL, "session-only");
    require(rename("/home/note", "/var/moved") == 0);
    absent("/home/note");
    verify("/var/moved", "session-only");
    require(unlink("/decoy") == 0);
    absent("/decoy");
    verify_at(lower, "etc/session", "pristine");
    verify_at(lower, "decoy", "SYNTHETIC\n");
    require(faccessat(lower, "var/moved", F_OK, 0) == -1 && errno == ENOENT);
    require(close(lower) == 0);
    int root = open("/", O_RDONLY | O_DIRECTORY);
    require(root >= 0 && syncfs(root) == 0 && close(root) == 0);
}
