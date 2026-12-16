// One private guest page, owned by PID 1, never mapped by an app or Xvfb.
// Bits 31:12 = guest page, 11:2 = word count minus one, 1:0 = direction.
#include <stdint.h>
#include <sys/mman.h>
#define PAGE_PORT 0x520
enum { RECEIVE_WORDS=0, RETURN_WORDS=1, VIDEO_WORDS=2 };
static unsigned char *transfer_page;
static unsigned transfer_address;

static void transfer_init(void) {
    transfer_page=mmap(NULL,4096,PROT_READ|PROT_WRITE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0);
    require(transfer_page!=MAP_FAILED && madvise(transfer_page,4096,MADV_DONTFORK)==0);
    memset(transfer_page,0,4096);
    require(mlock(transfer_page,4096)==0);
    int fd=open("/proc/self/pagemap",O_RDONLY|O_CLOEXEC);
    uint64_t entry=0;
    off_t offset=(off_t)((uintptr_t)transfer_page/4096*8);
    require(fd>=3 && pread(fd,&entry,sizeof entry,offset)==sizeof entry && close(fd)==0);
    uint64_t pfn=entry&((1ULL<<55)-1);
#ifdef WOW
    require((entry>>62)==2 && pfn>0 && pfn<131072);
#else
    require((entry>>62)==2 && pfn>0 && pfn<65536);
#endif
    transfer_address=(unsigned)(pfn<<12);
}
static void transfer_words(unsigned char *buf,unsigned n,unsigned op) {
    require(transfer_page && n && op<=VIDEO_WORDS);
    require(ioperm(PAGE_PORT,4,1)==0);
    for(unsigned pos=0;pos<n;pos+=4096) {
        unsigned length=(n-pos>4096)?4096:n-pos;
        unsigned bytes=(length+3U)&~3U;
        if(op!=RECEIVE_WORDS)memcpy(transfer_page,buf+pos,length);
        unsigned request=transfer_address|(bytes-4U)|op;
        __asm__ volatile("outl %0, %w1" : : "a"(request),"Nd"(PAGE_PORT) : "memory");
        if(op==RECEIVE_WORDS)memcpy(buf+pos,transfer_page,length);
        explicit_bzero(transfer_page,bytes);
    }
    require(ioperm(PAGE_PORT,4,0)==0);
}
