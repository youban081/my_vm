// Guest PID 1 sets up a read-only loop over a verified initramfs member.
// No host loop device, path, display, network or Wine process is used.
#include <linux/loop.h>
#define WINE_DIR "/usr/lib/x86_64-linux-gnu/wine/"
// Only builtins without registration resources or assembly manifests.
// Both link ends live in the guest. The system directory is never persisted.
#define SYSTEM32 APP_HOME "/drive_c/windows/system32/"
#ifdef WOW
#define SYSWOW64 APP_HOME "/drive_c/windows/syswow64/"
static void wine_shared_wow32(void) {
    int fd=open("/opt/shared32",O_RDONLY|O_CLOEXEC|O_NOFOLLOW);
    require(fd>=3);
    char list[4097];
    ssize_t n=read(fd,list,sizeof list-1);
    require(n>0 && (size_t)n<sizeof list-1 && close(fd)==0);
    list[n]=0;
    char *p=list;
    unsigned count=0;
    while(*p) {
        char *end=strchr(p,'\n');
        require(end!=NULL);
        *end=0;
        size_t len=(size_t)(end-p);
        require(len>=5 && len<64 && !strcmp(p+len-4,".dll"));
        for(size_t i=0;i<len-4;i++) {
            char c=p[i];
            require((c>='a' && c<='z') || (c>='0' && c<='9') || c=='_');
        }
        char src[192],dest[192];
        snprintf(src,sizeof src,WINE_DIR "i386-windows/%.63s",p);
        snprintf(dest,sizeof dest,SYSWOW64 "%.63s",p);
        require(access(src,R_OK)==0 && symlink(src,dest)==0);
        ++count;
        p=end+1;
    }
    require(count>0);
}
static void wine_prune_tree(int dirfd, unsigned depth) {
    if(depth>16)return;
    int copy=fcntl(dirfd,F_DUPFD_CLOEXEC,3);
    if(copy<0)return;
    DIR *dir=fdopendir(copy);
    if(!dir){(void)close(copy);return;}
    for(;;) {
        struct dirent *e=readdir(dir);
        if(!e)break;
        if(!strcmp(e->d_name,".") || !strcmp(e->d_name,".."))continue;
        struct stat st;
        if(fstatat(dirfd,e->d_name,&st,AT_SYMLINK_NOFOLLOW)!=0)continue;
        if(S_ISDIR(st.st_mode)) {
            int sub=openat(dirfd,e->d_name,O_DIRECTORY|O_RDONLY|O_NOFOLLOW|O_CLOEXEC);
            if(sub>=0) {
                wine_prune_tree(sub,depth+1);
                (void)close(sub);
            }
            (void)unlinkat(dirfd,e->d_name,AT_REMOVEDIR);
        } else {
            (void)unlinkat(dirfd,e->d_name,0);
        }
    }
    (void)closedir(dir);
}
static void wine_prune_ephemeral(void) {
    int home_fd = open(APP_HOME, O_DIRECTORY | O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (home_fd < 0) return;
    struct stat hst;
    if (fstat(home_fd, &hst) == 0 && S_ISDIR(hst.st_mode) && hst.st_uid == 65534) {
        int drive_fd = openat(home_fd, "drive_c", O_DIRECTORY | O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
        if (drive_fd >= 0) {
            struct stat dst;
            if (fstat(drive_fd, &dst) == 0 && S_ISDIR(dst.st_mode) && dst.st_uid == 65534) {
                (void)unlinkat(drive_fd, "VM-Input.exe", 0);
                int win_fd = openat(drive_fd, "windows", O_DIRECTORY | O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
                if (win_fd >= 0) {
                    wine_prune_tree(win_fd, 0);
                    (void)close(win_fd);
                    (void)unlinkat(drive_fd, "windows", AT_REMOVEDIR);
                }
            }
            (void)close(drive_fd);
        }
        int dos_fd = openat(home_fd, "dosdevices", O_DIRECTORY | O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
        if (dos_fd >= 0) {
            wine_prune_tree(dos_fd, 0);
            (void)close(dos_fd);
            (void)unlinkat(home_fd, "dosdevices", AT_REMOVEDIR);
        }
    }
    (void)close(home_fd);
}
#endif
static void wine_shared_files(void) {
    static const char *const modules[]={
        "user32.dll","msvcp140.dll","ucrtbase.dll","msvcr120.dll","msvcp120.dll",
        "crypt32.dll","winmm.dll","ntdll.dll","msvcrt.dll","rpcrt4.dll","gdi32.dll",
        "wininet.dll","dwrite.dll","setupapi.dll","kernel32.dll","dbghelp.dll",
        "shlwapi.dll","combase.dll","advapi32.dll","win32u.dll"
    };
    char src[192],dest[192];
    for(unsigned i=0;i<sizeof modules/sizeof modules[0];i++){
        snprintf(src,sizeof src,WINE_DIR "x86_64-windows/%s",modules[i]);
        snprintf(dest,sizeof dest,SYSTEM32 "%s",modules[i]);
        require(access(src,R_OK)==0 && symlink(src,dest)==0);
    }
    DIR *dir=opendir("/usr/share/wine/nls");
    require(dir!=NULL);
    for(;;){
        errno=0;
        struct dirent *e=readdir(dir);
        if(!e){require(!errno);break;}
        const char *name=e->d_name;
        size_t n=strlen(name);
        if(n<5 || strcmp(name+n-4,".nls") || !strcmp(name,"sortdefault.nls"))continue;
        require(n<64);
        snprintf(src,sizeof src,"/usr/share/wine/nls/%.63s",name);
        snprintf(dest,sizeof dest,SYSTEM32 "%.63s",name);
        require(symlink(src,dest)==0);
    }
    require(closedir(dir)==0);
}
static void wine_setup(int devices,
#ifdef WOW
unsigned char *base,
#endif
const unsigned char *exe,unsigned len) {
    const int families[]={AF_INET,AF_INET6};
    const int types[]={SOCK_STREAM,SOCK_DGRAM};
    for(unsigned i=0;i<2;i++)for(unsigned j=0;j<2;j++){
        int probe=socket(families[i],types[j],0);
        if(probe>=0){(void)close(probe);require(0);}
        require(errno==EAFNOSUPPORT);
    }
#ifdef WOW
    int image=open("/wow.sqfs",O_RDONLY|O_CLOEXEC|O_NOFOLLOW);
#else
    int image=open("/wine.sqfs",O_RDONLY|O_CLOEXEC|O_NOFOLLOW);
#endif
    int loop=openat(devices,"loop0",O_RDONLY|O_CLOEXEC);
    require(image>=3 && loop>=3);
    struct loop_config cfg={.fd=(unsigned)image,.info={.lo_flags=LO_FLAGS_READ_ONLY}};
    require(ioctl(loop,LOOP_CONFIGURE,&cfg)==0);
    char path[64];snprintf(path,sizeof path,"/proc/self/fd/%d",loop);
    require(mount(path,"/opt","squashfs",MS_RDONLY|MS_NOSUID|MS_NODEV,NULL)==0);
    require(close(image)==0 && close(loop)==0);
    require(mount("tmpfs","/dev","tmpfs",MS_NOSUID|MS_NOEXEC,"size=1m,mode=755")==0);
    require(mknod("/dev/null",S_IFCHR|0666,makedev(1,3))==0 && chmod("/dev/null",0666)==0);
    require(mknod("/dev/zero",S_IFCHR|0444,makedev(1,5))==0);
    require(mknod("/dev/urandom",S_IFCHR|0444,makedev(1,9))==0);
    require(mknod("/dev/random",S_IFCHR|0444,makedev(1,8))==0);
    require(mkdir("/dev/shm",01777)==0 && chmod("/dev/shm",01777)==0);
    absent("/dev/vda");absent("/dev/loop0");absent("/dev/kvm");absent("/dev/dri");
    if(mkdir(APP_HOME "/drive_c",0700))require(errno==EEXIST);
    require(chown(APP_HOME "/drive_c",65534,65534)==0);
    require(mkdir(APP_HOME "/dosdevices",0700)==0 && chown(APP_HOME "/dosdevices",65534,65534)==0);
    require(symlink("../drive_c",APP_HOME "/dosdevices/c:")==0);
    require(mkdir(APP_HOME "/drive_c/windows",0755)==0 && chown(APP_HOME "/drive_c/windows",65534,65534)==0);
    require(mkdir(APP_HOME "/drive_c/windows/system32",0755)==0 && chown(APP_HOME "/drive_c/windows/system32",65534,65534)==0);
    wine_shared_files();
    require(symlink(WINE_DIR "x86_64-windows/zlib1.dll",APP_HOME "/drive_c/windows/system32/zlib1.dll")==0);
#ifdef WOW
    require(mkdir(APP_HOME "/drive_c/windows/syswow64",0755)==0 && chown(APP_HOME "/drive_c/windows/syswow64",65534,65534)==0);
    wine_shared_wow32();
    require(symlink(WINE_DIR "i386-windows/zlib1.dll",APP_HOME "/drive_c/windows/syswow64/zlib1.dll")==0);
#endif
    int fd=open(APP_HOME "/drive_c/VM-Input.exe",O_WRONLY|O_CREAT|O_EXCL|O_NOFOLLOW,0555);
    require(fd>=3);
#ifdef WOW
    unsigned released=0;
    for(unsigned pos=0;pos<len;) {
        unsigned chunk=len-pos>1048576U ? 1048576U : len-pos;
        write_all(fd,exe+pos,chunk);
        pos+=chunk;
        release_pages(base,&released,8U+pos);
    }
    require(close(fd)==0);
#else
    write_all(fd,exe,len);
    require(close(fd)==0);
#endif
}
static _Noreturn void wine_run(void) {
    if(mkdir("/tmp/user",0700) || chdir(APP_HOME "/drive_c"))_exit(125);
    // Keep relative data/config lookups local to the selected program.
    char folder[sizeof wine_target];
    memcpy(folder,wine_target,sizeof folder);
    char *last=strrchr(folder,'\\');
    if(!last)_exit(125);
    if(last>folder+2){
        *last=0;
        for(char *p=folder+3;*p;p++)if(*p=='\\')*p='/';
        if(chdir(folder+3))_exit(125);
    }
    char *const env[]={"PATH=" WINE_DIR ":/usr/bin","USER=app","HOME=/tmp/user","LANG=C.UTF-8",
        "TZ=UTC","DISPLAY=:0","WINEARCH=win64","WINEPREFIX=" APP_HOME,"WINEDEBUG=-all",
        "WINEDLLOVERRIDES=winemenubuilder.exe,mscoree,mshtml,winedbg.exe=",
        "WINESERVER=" WINE_DIR "wineserver","WINELOADER=" WINE_DIR "wine",NULL};
    pid_t child=fork();
    if(child<0)_exit(125);
    if(!child){
        char *const args[]={"wine",wine_target,NULL};
        execve(WINE_DIR "wine",args,env);
        _exit(126);
    }
    int status;
    if(waitpid(child,&status,0)!=child || !WIFEXITED(status))_exit(125);
    if(WEXITSTATUS(status))_exit(WEXITSTATUS(status));
    char *const args[]={"wineserver","-w",NULL};
    execve(WINE_DIR "wineserver",args,env);
    _exit(126);
}
