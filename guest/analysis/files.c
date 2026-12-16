// Small file utilities for single-file apps, never run by the host or guest PID 1.
// Only plain paths are accepted. No flags, recursion or command dispatch via shell.
#define _GNU_SOURCE
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static int copy(int src, int dst) {
    char buf[4096];
    for (;;) {
        ssize_t len=read(src,buf,sizeof buf);
        if (len<=0) return (int)len;
        for (ssize_t off=0; off<len;) {
            ssize_t n=write(dst,buf+off,(size_t)(len-off));
            if (n<=0) return -1;
            off+=n;
        }
    }
}

static int copy_to(const char *from, const char *to) {
    int src=open(from,O_RDONLY|O_CLOEXEC);
    if (src<0) return -1;
    int dst=STDOUT_FILENO;
    if (to) {
        dst=open(to,O_CREAT|O_WRONLY|O_CLOEXEC,0666);
        struct stat a,b;
        if (dst<0 || fstat(src,&a) || fstat(dst,&b) || !S_ISREG(a.st_mode) ||
            !S_ISREG(b.st_mode) || (a.st_dev==b.st_dev && a.st_ino==b.st_ino) ||
            ftruncate(dst,0)) return -1;
    }
    if (copy(src,dst) || close(src)) return -1;
    return to ? close(dst) : 0;
}

static int list(const char *path) {
    DIR *dir=opendir(path);
    if (!dir) return -1;
    for (;;) {
        errno=0;
        struct dirent *e=readdir(dir);
        if (!e) return errno ? -1 : closedir(dir);
        if (e->d_name[0]!='.' && puts(e->d_name)<0) return -1;
    }
}

static int run(const char *name,int n,char **args) {
    for (int i=0;i<n;++i) if (*args[i]=='-') return -1;
    if (!strcmp(name,"ls") && n<=1) return list(n ? args[0] : ".");
    if (!strcmp(name,"cat") && !n) return copy(STDIN_FILENO,STDOUT_FILENO);
    if (!n) return -1;
    if (!strcmp(name,"cp") && n==2) return copy_to(args[0],args[1]);
    if (!strcmp(name,"mv") && n==2) return rename(args[0],args[1]);
    for (int i=0;i<n;++i) {
        char *arg=args[i];
        int err;
        if (!strcmp(name,"cat")) err=copy_to(arg,NULL);
        else if (!strcmp(name,"rm")) err=unlink(arg);
        else if (!strcmp(name,"mkdir")) err=mkdir(arg,0777);
        else if (!strcmp(name,"rmdir")) err=rmdir(arg);
        else if (!strcmp(name,"touch")) {
            int fd=open(arg,O_CREAT|O_WRONLY|O_CLOEXEC,0666);
            err=fd<0 || futimens(fd,NULL) || close(fd);
        } else return -1;
        if (err) return -1;
    }
    return 0;
}

int main(int argc, char **argv) {
    if (argc<1 || getuid()!=65534) return 1;
    const char *name=strrchr(argv[0],'/');
    if (run(name ? name+1 : argv[0],argc-1,argv+1) || fflush(stdout)) {
        fputs("file operation failed (plain paths only)\n",stderr);
        return 1;
    }
    return 0;
}
