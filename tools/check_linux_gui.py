"""Single VM, generated harmless ELF, real X11, offline sockets and encrypted home persistence."""
from pathlib import Path
import json,os,secrets,subprocess,tempfile,time
from analysis import ROOT
from apps import AppRun,install,load,validate
from vault import Vault,APP
from check_analysis import clean

SOURCE=r'''
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <fcntl.h>
#include <errno.h>
#include <sys/stat.h>
#include <sys/socket.h>
#include <sys/wait.h>
int main(void) {
    if (getuid()!=65534 || strcmp(getenv("HOME"),"/home/app") || access("/dev/vda",F_OK)==0 || access("/dev/dri",F_OK)==0) return 11;
    if(socket(AF_INET,SOCK_STREAM,0)!=-1 || errno!=EAFNOSUPPORT) return 12;
    if(socket(AF_INET6,SOCK_STREAM,0)!=-1 || errno!=EAFNOSUPPORT) return 13;
    int restored=!access(".config/value",F_OK);
    if(restored) {
        FILE *f=fopen(".config/value","rb");
        char b[50000];
        if(!f || fread(b,1,sizeof b,f)!=sizeof b || b[0]!='A' || b[49999]!='Z' || fclose(f))return 14;
    }else {
        if(mkdir(".config",0700))return 15;
        FILE *f=fopen(".config/value","wb");
        char b[50000];memset(b,'A',sizeof b);b[49999]='Z';
        if(!f || fwrite(b,1,sizeof b,f)!=sizeof b || fclose(f))return 16;
        if(mkdir("empty",0700))return 17;
        FILE *k=fopen(".config/한글 파일.txt","wb");
        if(!k || fputs("UTF-8 content",k)<0 || fclose(k))return 17;
    }
    printf("%s; offline sockets denied; UID65534\n",restored?"restored":"created");
    CHANGE
    pid_t child=fork();if(child<0)return 18;
    if(!child){execl("/usr/bin/xmessage","xmessage","-geometry","300x160+0+0","-buttons","OK:0","KVM offline GUI",(char*)0);_exit(19);}
    int status;if(waitpid(child,&status,0)!=child || !WIFEXITED(status))return 20;
    return WEXITSTATUS(status);
}
'''


def main():
    if not __debug__:raise RuntimeError('assertions required')
    clean();rows=[]
    routes=Path('/proc/net/route').read_bytes()
    dns=Path('/etc/resolv.conf').read_bytes()
    with tempfile.TemporaryDirectory() as tmp:
        root=Path(tmp);v=Vault(root/'folder');pw=secrets.token_urlsafe(20);v.unlock(pw,create=True)
        def make(change=''):
            dest=root/'guest-only'
            subprocess.run(['gcc','-Os','-s','-x','c','-o',dest,'-'],input=SOURCE.replace('CHANGE',change).encode(),check=True)
            dest.chmod(0o600);return dest.read_bytes()
        code=make()
        def run(case,name,expected=True,cancel=False):
            rev=v.items[APP+name][0];r=AppRun(v,name)
            start=time.monotonic();colors=0
            try:
                while r.session.process.poll() is None and time.monotonic()-start<62:
                    frame=r.session.frame()
                    if frame:
                        colors=max(colors,len(set(frame)))
                        if cancel:
                            r.session.stop()
                        else:r.session.send((1|(15<<8)|(148<<17)).to_bytes(4,'little') if r.session.frames>=4 else bytes(4))
                    time.sleep(.02)
                result=r.finish(v)
            except (ValueError,KeyError):
                assert not expected,(case,getattr(r.session,'raw',None))
                assert v.items[APP+name][0]==rev
                result=dict(success=False,discarded=True)
            else:
                assert expected and result['success'],(case,result,getattr(r.session,'raw',None))
                assert colors>=2 and r.session.frames>=4
                assert 'offline sockets denied' in result['output'],(case,result)
                if case=='restore':assert result['output'].startswith('restored')
            assert r.session.process.poll() is not None
            clean()
            rows.append(dict(case=case,frames=r.session.frames,colors=colors,**result));print(case,'passed',flush=True)
        install(v,'a',code,gui=True);install(v,'b',code,gui=True)
        run('create','a');run('separate-home','b')
        a=load(v,'a')[1];assert len(a)>32768 and validate(a,True)==4
        v.lock()
        for p in (root/'folder').iterdir():assert b'A'*50 not in p.read_bytes()
        v.unlock(pw)
        run('restore','a')
        install(v,'large-elf',code.ljust(1048576,b'\0'),gui=True);run('max-code-stream','large-elf')
        assert load(v,'a')[1]==a
        for name,change in [('symlink','if(symlink("/etc/session","bad"))return 30;'),('hardlink','if(link(".config/value","bad"))return 30;'),('fifo','if(mkfifo("bad",0600))return 30;'),('count','for(int i=0;i<129;i++){char n[16];snprintf(n,sizeof n,"x%d",i);int f=creat(n,0600);if(f<0||close(f))return 30;}'),('quota','int f=creat("large",0600);if(f<0||ftruncate(f,131072)||close(f))return 30;')]:
            install(v,name,make(change),gui=True);run(name,name,False)
        run('cancel','a',False,True)
        assert load(v,'a')[1]==a
        v.lock()
    clean()
    assert Path('/proc/net/route').read_bytes()==routes and Path('/etc/resolv.conf').read_bytes()==dns
    out=ROOT/'docs/evidence/gui/hardware.json'
    out.write_text(json.dumps(dict(cases=rows,guest_mib=64,host_network_unchanged=True,remaining_scopes=0,pending_sessions=0),indent=2)+'\n')

if __name__=='__main__':main()
