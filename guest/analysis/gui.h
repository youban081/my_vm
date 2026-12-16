// All X11 connections below stay inside the guest. The host receives RGB332 only.
#include <arpa/inet.h>
#include <sys/mman.h>
#include <stdlib.h>
typedef struct _XDisplay XDisplay;
extern XDisplay *XOpenDisplay(const char *);
extern int XCloseDisplay(XDisplay *);
extern int XFlush(XDisplay *);
extern unsigned long XkbKeycodeToKeysym(XDisplay *,unsigned char,int,int);
extern unsigned char XKeysymToKeycode(XDisplay *, unsigned long);
extern int XTestFakeMotionEvent(XDisplay *,int,int,int,unsigned long);
extern int XTestFakeButtonEvent(XDisplay *,unsigned int,int,unsigned long);
extern int XTestFakeKeyEvent(XDisplay *,unsigned int,int,unsigned long);
extern int (*XSetIOErrorHandler(int (*)(XDisplay *)))(XDisplay *);
static pid_t xserver;
static const uid_t XVFB_UID = 65533;
static int gui_io_error(XDisplay *d) {
    (void)d;
    reboot(RB_AUTOBOOT);
    _exit(1);
}
#ifdef WINE
#define GUI_SCALE (wine_wide ? 2U : 1U)
#else
#define GUI_SCALE 1U
#endif
// stdout/stderr intentionally survive exec as Xvfb-owned log descriptors.
// GCC's FD analyzer reports these inherited standard streams as leaks.
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wanalyzer-fd-leak"
static void gui_setup(void) {
#ifdef WOW
    require(mount("tmpfs","/tmp","tmpfs",MS_NOSUID|MS_NODEV,"size=16m,mode=1777")==0);
#else
    require(mount("tmpfs","/tmp","tmpfs",MS_NOSUID|MS_NODEV,"size=8m,mode=1777")==0);
#endif
    require(mkdir("/tmp/frames",0700)==0 && chown("/tmp/frames",XVFB_UID,XVFB_UID)==0);
    require(mkdir("/tmp/.X11-unix",01777)==0);
    int sink=open("/tmp/xserver.log",O_WRONLY|O_CREAT|O_EXCL|O_CLOEXEC,0600);
    require(sink>=0);
    xserver=fork();require(xserver>=0);
    if (!xserver) {
        if(dup2(sink,0)<0 || dup2(sink,1)<0 || dup2(sink,2)<0) _exit(125);
        if(close(sink)) _exit(125);
        close_range(3,~0U,0);
        // Isolate Xvfb on a separate UID (65533) from untrusted guest apps (65534),
        // disable dumpability, cap resources, and enforce strict x86-64 seccomp.
        struct rlimit rcore={0,0}, rnofile={64,64}, rnproc={16,16};
        if(setrlimit(RLIMIT_CORE,&rcore)||setrlimit(RLIMIT_NOFILE,&rnofile)||setrlimit(RLIMIT_NPROC,&rnproc)) _exit(125);
        if(setgroups(0,NULL)||setgid(XVFB_UID)||setuid(XVFB_UID)||prctl(PR_SET_DUMPABLE,0,0,0,0)||prctl(PR_SET_NO_NEW_PRIVS,1,0,0,0)) _exit(125);
        xvfb_seccomp_lock();
        char *const env[]={"PATH=/usr/bin","HOME=/tmp","LANG=C",NULL};
        char *const args[]={"Xvfb",":0","-screen","0",GUI_SCALE==2?"960x640x24":"480x320x24","-nolisten","tcp","-nolisten","inet6","-ac","-noreset","-extension","GLX","-fp","/usr/share/fonts/X11/misc","-fbdir","/tmp/frames",NULL};
        execve("/usr/bin/Xvfb",args,env);_exit(126);
    }
    require(close(sink)==0);
    XDisplay *ready=NULL;
    for(unsigned i=0;i<300 && !ready;i++) {ready=XOpenDisplay(":0");if(!ready)usleep(10000);}
    require(ready!=NULL);XCloseDisplay(ready);
}
#pragma GCC diagnostic pop
static int gui_wait(pid_t child,int *status,struct rusage *usage) {
    XSetIOErrorHandler(gui_io_error);
    XDisplay *d=NULL;
    for(unsigned i=0;i<300 && !d;i++) {
        d=XOpenDisplay(":0");
        if(!d) usleep(10000);
    }
    require(d!=NULL);
    int frames_dir=open("/tmp/frames",O_DIRECTORY|O_RDONLY|O_NOFOLLOW|O_CLOEXEC);
    require(frames_dir>=0);
    struct stat dst;
    require(fstat(frames_dir,&dst)==0 && S_ISDIR(dst.st_mode) && dst.st_uid==XVFB_UID);
    int fd=openat(frames_dir,"Xvfb_screen0",O_RDONLY|O_NOFOLLOW|O_CLOEXEC);
    require(close(frames_dir)==0 && fd>=0);
    struct stat st;
    require(fstat(fd,&st)==0 && S_ISREG(st.st_mode) && st.st_uid==XVFB_UID && st.st_nlink==1 && st.st_size>480*320*4 && st.st_size<4*1024*1024);
    unsigned char *map=mmap(NULL,(size_t)st.st_size,PROT_READ,MAP_SHARED,fd,0);
    require(map!=MAP_FAILED && close(fd)==0);
    unsigned head[25];memcpy(head,map,sizeof head);
    for(unsigned i=0;i<25;i++)head[i]=ntohl(head[i]);
    const unsigned scale=GUI_SCALE,width=480*scale,height=320*scale;
    require(head[1]==7 && head[4]==width && head[5]==height && head[11]==32 && head[12]==width*4);
    size_t offset=(size_t)head[0]+(size_t)head[19]*12;
    require(offset+width*height*4<=(size_t)st.st_size);
    static unsigned char pixels[480*320];
    require(ioperm(VIDEO,8,1)==0);
    for(unsigned frames=0;frames<18000;frames++) {
        pid_t done=wait4(child,status,WNOHANG,usage);
        require(done==0 || done==child);
        if(done==child)break;
        // Keep the existing bounded RGB332 channel even for a larger desktop.
        for(unsigned y=0;y<320;y++)for(unsigned x=0;x<480;x++) {
            const unsigned char *p=map+offset+(y*width+x)*scale*4;
            unsigned r=p[2],g=p[1],b=p[0];
            if(scale==2){
                const unsigned char *q=p+width*4;
                r=(r+p[6]+q[2]+q[6]+2U)/4U;
                g=(g+p[5]+q[1]+q[5]+2U)/4U;
                b=(b+p[4]+q[0]+q[4]+2U)/4U;
            }
            pixels[y*480+x]=(unsigned char)((r&224)|((g&224)>>3)|(b>>6));
        }
#ifdef WINE
        transfer_words(pixels,sizeof pixels,VIDEO_WORDS);
#else
        for(unsigned off=0;off<sizeof pixels;off+=3840) outsl(VIDEO,pixels+off,960);
#endif
        unsigned p=inl(INPUT);
        unsigned k=p&255,v=p>>8;
        if(k==1 || k==3 || k==4 || k==5) {
            require((v&511)<480 && (v>>9)<320);
            unsigned btn=k==1?1U:k==3?3U:k==4?4U:5U;
            XTestFakeMotionEvent(d,0,(int)((v&511)*scale+scale/2),(int)((v>>9)*scale+scale/2),0);
            XTestFakeButtonEvent(d,btn,1,0);XTestFakeButtonEvent(d,btn,0,0);
        }else if(k==2) {
            require((v>=32&&v<=126)||v==0xff08||v==0xff09||v==0xff0d||v==0xff1b||(v>=0xff50&&v<=0xff57)||v==0xffff);
            unsigned char key=XKeysymToKeycode(d,v);
            int shift=XkbKeycodeToKeysym(d,key,0,0)!=v && XkbKeycodeToKeysym(d,key,0,1)==v;
            unsigned char modifier=XKeysymToKeycode(d,0xffe1);
            if(shift)XTestFakeKeyEvent(d,modifier,1,0);
            XTestFakeKeyEvent(d,key,1,0);XTestFakeKeyEvent(d,key,0,0);
            if(shift)XTestFakeKeyEvent(d,modifier,0,0);
        }else require(p==0);
        XFlush(d);
        usleep(30000);
        require(frames<17999);
    }
    require(ioperm(VIDEO,8,0)==0 && munmap(map,(size_t)st.st_size)==0);
    XCloseDisplay(d);
    return 0;
}
