// PID 1 owns the app channel (no host path or vault key): LE magic, u32 stream length, stream, then (u8 name len, u32 size, name, contents) records. Line count is fixed: require() logs __LINE__ and the pinned init hash depends on it.
#define APP_HOME "/home/app"
#ifdef WINE
#include "wine-transfer.h"
static int wine_wide;
static char wine_target[225]="C:\\VM-Input.exe";
#endif
#ifdef WOW
#define STATE_MAX 67108864U
#define APP_FILES 4096U
#elif defined(WINE)
#define STATE_MAX 5242880U
#define APP_FILES 1024U
#elif defined(GUI)
#define STATE_MAX 131072U
#define APP_FILES 128U
#else
#define STATE_MAX 32768U
#define APP_FILES 8U
#endif
#ifndef OUTPUT_MAX // the download image (tools/prepare_download_image.py) passes 1048608U
#define OUTPUT_MAX 8192U
#endif

static unsigned word(const unsigned char *p) {
    unsigned n;
    memcpy(&n, p, sizeof n);
    return n;
}

static int valid_name(const unsigned char *name, unsigned len) {
    #ifdef GUI
    if (!len || len>240 || name[0]=='/') return 0;
    unsigned start=0;
    for(unsigned i=0;i<=len;i++) if(i==len || name[i]=='/') {
        unsigned k=i-start;
        if ((!k && i!=len) || (k==1 && name[start]=='.') || (k==2 && name[start]=='.'&&name[start+1]=='.'))return 0;
        start=i+1;
    }
    for(unsigned i=0;i<len;i++) {unsigned char c=name[i];if(c<32 || c==127 || c=='\\')return 0;}
    return 1;
    #else
    if (!len || len > 63 || (len == 1 && name[0] == '.') ||
        (len == 2 && !memcmp(name, "..", 2))) return 0;
    for (unsigned i=0; i<len; i++) {
        unsigned char c=name[i];
        if (!((c>='a' && c<='z') || (c>='A' && c<='Z') ||
              (c>='0' && c<='9') || c=='.' || c=='_' || c=='-')) return 0;
    }
    return 1;
    #endif
}

static void receive_words(unsigned char *buf, unsigned n) {
#ifdef WINE
    transfer_words(buf,n,RECEIVE_WORDS);
#else
    // Touch each destination page before REP INS to avoid partial I/O on fault.
    explicit_bzero(buf, (n+3U)&~3U);
    for (unsigned i = 0; i < n; i += 4096) {
        unsigned len = n-i < 4096 ? n-i : 4096;
        insl(0x51c, buf+i, (len+3)/4);
    }
#endif
}

static int stream_file(const char *path) {
    int fd=open(path,O_CREAT|O_EXCL|O_NOFOLLOW|O_CLOEXEC|O_RDWR,0600);
    require(fd>=3 && unlink(path)==0);
    return fd;
}
#include "download-output.h"
static void write_all(int fd, const unsigned char *data, unsigned len) {
    unsigned done=0;
    while(done<len) {
        ssize_t n=write(fd,data+done,len-done);
        require(n>0);
        done+=(unsigned)n;
    }
}

#ifdef WOW
static void release_pages(unsigned char *base, unsigned *released, unsigned consumed) {
    unsigned end=consumed & ~4095U;
    if(end>*released) {
        explicit_bzero(base+*released,end-*released);
        require(madvise(base+*released,end-*released,MADV_DONTNEED)==0);
        *released=end;
    }
}
static void wine_prune_ephemeral(void);
#endif

static void restore_app(unsigned char *buf, unsigned n, int *input, int *output
#ifdef WOW
, unsigned char *base, unsigned state_offset, unsigned state_len
#elif defined(WINE)
, const unsigned char *state, unsigned state_len
#endif
) {
    require(n>=8 && n<=8+4096+STATE_MAX);
    receive_words(buf,n);
    require(!memcmp(buf,
#ifdef GUI
"GUI1"
#else
"APP1"
#endif
,4));
    unsigned len=word(buf+4);
    require(len<=4096 && n>=8+len && n-8-len<=STATE_MAX);
    *input=stream_file("/input");
    *output=output_stream();
    require(write(*input,buf+8,len)==(ssize_t)len && lseek(*input,0,SEEK_SET)==0);
#ifdef WINE
    require(n==8+len && len<=221 && state_len<=STATE_MAX);
    transfer_words(buf,n,RETURN_WORDS);
    // A leading colon is a display flag. Colons are forbidden in target paths.
    unsigned char *target=buf+8;
    if(len && *target==':'){wine_wide=1;target++;len--;}
    require(len<=220);
    if(len) {
        require(valid_name(target,len) && len>=5 && !strncasecmp((char*)target+len-4,".exe",4));
        memcpy(wine_target+3,target,len);
        wine_target[3+len]=0;
        for(unsigned i=3;i<3+len;i++) {
            require(wine_target[i]!=':');
            if(wine_target[i]=='/')wine_target[i]='\\';
        }
    }
#ifdef WOW
    buf=base+state_offset;
    unsigned released=(state_offset+4095U)&~4095U;
    n=state_len;
#else
    buf=(unsigned char*)state;
    n=state_len;
#endif
#endif
    require(mkdir(APP_HOME,0700)==0);
#ifdef WOW
    require(mount("tmpfs",APP_HOME,"tmpfs",MS_NOSUID|MS_NODEV,"size=224m,nr_inodes=16384,mode=700,uid=65534,gid=65534")==0);
#elif defined(WINE)
    require(mount("tmpfs",APP_HOME,"tmpfs",MS_NOSUID|MS_NODEV,"size=112m,nr_inodes=4096,mode=700,uid=65534,gid=65534")==0);
#elif defined(GUI)
    require(mount("tmpfs",APP_HOME,"tmpfs",MS_NOSUID|MS_NODEV,"size=2m,mode=700,uid=65534,gid=65534")==0);
#endif
    int home=open(APP_HOME,O_DIRECTORY|O_NOFOLLOW|O_RDONLY|O_CLOEXEC);
    require(home>=3);
    unsigned count=0;
#ifdef WINE
    unsigned pos=0;
#else
    unsigned pos=8+len;
#endif
    for (; pos<n;) {
        require(++count<=APP_FILES && n-pos>=5);
        unsigned k=buf[pos], size=word(buf+pos+1);
        pos+=5;
        require(k<=n-pos && size<=n-pos-k && valid_name(buf+pos,k));
        char name[241]={0};
        memcpy(name,buf+pos,k);
        pos+=k;
        #ifdef GUI
        if(name[k-1]=='/') {
            require(size==0);name[k-1]='\0';
            require(mkdirat(home,name,0700)==0 && fchownat(home,name,65534,65534,AT_SYMLINK_NOFOLLOW)==0);
            continue;
        }
        #endif
        int fd=openat(home,name,O_WRONLY|O_CREAT|O_EXCL|O_NOFOLLOW,0600);
        require(fd>=0);
        write_all(fd,buf+pos,size);
        require(fchown(fd,65534,65534)==0 && close(fd)==0);
        pos+=size;
#ifdef WOW
        if(state_offset+pos>released+1048576U) release_pages(base,&released,state_offset+pos);
#endif
    }
#ifdef WOW
    release_pages(base,&released,state_offset+n);
#endif
    require(fchown(home,65534,65534)==0 && close(home)==0);
#ifndef WINE
    outsl(0x51c,buf,(n+3)/4);
#endif
}

static unsigned read_regular(int fd, unsigned char *dest, unsigned limit, int linked) {
    struct stat st;
    require(fd>=0 && fstat(fd,&st)==0 && S_ISREG(st.st_mode));
    require(!linked || (st.st_uid==65534 && st.st_nlink==1));
    require(st.st_size>=0 && st.st_size<=limit);
    unsigned len=(unsigned)st.st_size;
    require(pread(fd,dest,len,0)==(ssize_t)len && close(fd)==0);
    return len;
}

#ifdef GUI
#include "gui-files.h"
#endif

// Only after all descendants have been reaped. Reject the entire save on
// unsupported names, special files, links, directories or quota overflow.
static void collect_app(unsigned char *buf, int output, int success) {
    memcpy(buf,"OUT1",4);
    unsigned len=read_regular(output,buf+8,OUTPUT_MAX,0);
    memcpy(buf+4,&len,4);
    unsigned pos=8+len, end=pos+STATE_MAX;
    if (success) {
#ifdef WOW
        wine_prune_ephemeral();
#endif
        DIR *home=opendir(APP_HOME);
        require(home!=NULL);
        unsigned count=0;
        #ifdef GUI
        pos=gui_files(dirfd(home),"",buf,pos,end,&count,0);
        #else
        for (;;) {
            errno=0;
            struct dirent *e=readdir(home);
            if (!e) {
                require(!errno);
                break;
            }
            if (!strcmp(e->d_name,".") || !strcmp(e->d_name,"..")) continue;
            unsigned k=(unsigned)strlen(e->d_name);
            require(++count<=APP_FILES && valid_name((unsigned char *)e->d_name,k));
            require(end-pos>=5+k);
            int fd=openat(dirfd(home),e->d_name,O_RDONLY|O_NOFOLLOW|O_NONBLOCK|O_CLOEXEC);
            unsigned size=read_regular(fd,buf+pos+5+k,end-pos-5-k,1);
            buf[pos]=(unsigned char)k;
            memcpy(buf+pos+1,&size,4);
            memcpy(buf+pos+5,e->d_name,k);
            pos+=5+k+size;
        }
        #endif
        require(closedir(home)==0);
    }
    require(ioperm(0x518,8,1)==0);
    outl(pos,0x518);
#ifdef WINE
    transfer_words(buf,pos,RETURN_WORDS);
#else
    outsl(0x51c,buf,(pos+3)/4);
#endif
    require(ioperm(0x518,8,0)==0);
    explicit_bzero(buf,pos);
}
