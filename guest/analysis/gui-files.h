// Flat records contain relative paths. Directories precede their children.
static unsigned gui_files(int directory, const char *prefix, unsigned char *buf,
                          unsigned pos, unsigned end, unsigned *count, unsigned depth) {
#ifdef WINE
    require(depth<=16);
#else
    require(depth<=8);
#endif
    int copy=fcntl(directory,F_DUPFD_CLOEXEC,3);require(copy>=0);
    DIR *dir=fdopendir(copy);require(dir!=NULL);
    for(;;) {
        errno=0;struct dirent *e=readdir(dir);
        if(!e) {require(!errno);break;}
        if(!strcmp(e->d_name,".")||!strcmp(e->d_name,".."))continue;
#ifdef WINE
        // Wine builds these guest-only drive links and system files on each boot.
        if(!depth && strcmp(e->d_name,"drive_c") && strcmp(e->d_name,"user.reg") &&
           strcmp(e->d_name,"system.reg") && strcmp(e->d_name,"userdef.reg"))continue;
        if(!strcmp(prefix,"drive_c/") && (!strcasecmp(e->d_name,"windows") ||
           !strcasecmp(e->d_name,"VM-Input.exe")))continue;
#endif
        require(++*count<=APP_FILES);
        char name[241];int n=snprintf(name,sizeof name,"%s%s",prefix,e->d_name);
        require(n>0 && n<240 && valid_name((unsigned char*)name,(unsigned)n));
        struct stat st;require(fstatat(directory,e->d_name,&st,AT_SYMLINK_NOFOLLOW)==0 && st.st_uid==65534);
        unsigned len=(unsigned)n;
        if(S_ISDIR(st.st_mode))name[len++]='/';
        require(end-pos>=5+len);
        unsigned size=0;
        if(S_ISREG(st.st_mode)) {
            int fd=openat(directory,e->d_name,O_RDONLY|O_NOFOLLOW|O_NONBLOCK|O_CLOEXEC);
            size=read_regular(fd,buf+pos+5+len,end-pos-5-len,1);
#ifdef WOW
            (void)unlinkat(directory,e->d_name,0);
#endif
        }else require(S_ISDIR(st.st_mode));
        buf[pos]=(unsigned char)len;memcpy(buf+pos+1,&size,4);memcpy(buf+pos+5,name,len);
        pos+=5+len+size;
        if(S_ISDIR(st.st_mode)) {
            int sub=openat(directory,e->d_name,O_DIRECTORY|O_RDONLY|O_NOFOLLOW|O_CLOEXEC);require(sub>=0);
            name[len]='\0';pos=gui_files(sub,name,buf,pos,end,count,depth+1);
            require(close(sub)==0);
        }
    }
    require(closedir(dir)==0);return pos;
}
