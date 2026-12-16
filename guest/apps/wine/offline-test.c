// Freestanding harmless x64 PE fixture, built with GNU ld and executed only in the VM.
typedef unsigned U;
typedef unsigned long long Handle;
extern void ExitProcess(U);
extern int MessageBoxA(void*,const char*,const char*,U);
extern int WSAStartup(unsigned short,void*);
extern Handle socket(int,int,int);
extern int WSACleanup(void);
extern U GetModuleFileNameA(void*,char*,U);
extern int lstrcmpiA(const char*,const char*);
extern int CopyFileA(const char*,const char*,int);
extern int CreateDirectoryA(const char*,void*);
extern U GetFileAttributesA(const char*);
extern Handle CreateFileA(const char*,U,U,void*,U,U,void*);
extern int WriteFile(Handle,const void*,U,U*,void*);
extern int CloseHandle(Handle);
extern int RegCreateKeyA(Handle,const char*,Handle*);
extern int RegSetValueExA(Handle,const char*,U,U,const void*,U);
extern int RegQueryValueExA(Handle,const char*,U*,U*,void*,U*);
extern int RegCloseKey(Handle);
#define DEST "C:\\Program Files\\Pocket\\Proof.exe"
#define INPUT "C:\\VM-Input.exe"
#define MARK "C:\\Pocket.dat"
#define HKCU 0xffffffff80000001ULL
static U test(void){
    char name[260],wsa[512];
    if(!GetModuleFileNameA(0,name,260))return 11;
    if(WSAStartup(0x202,wsa))return 12;
    if(socket(2,1,6)!=~0ULL || socket(23,1,6)!=~0ULL || socket(2,2,17)!=~0ULL || socket(23,2,17)!=~0ULL)return 13;
    WSACleanup();
    if(GetFileAttributesA("Z:\\dev\\vda")!=0xffffffff || GetFileAttributesA("Z:\\dev\\kvm")!=0xffffffff ||
       GetFileAttributesA("Z:\\home")!=0xffffffff)return 14;
    Handle key;
    if(RegCreateKeyA(HKCU,"Software\\PocketTest",&key))return 15;
    U value=12345678,n=4;
    int install=!lstrcmpiA(name,INPUT);
    if(install){
        if(GetFileAttributesA(MARK)!=0xffffffff)return 16;
        if(!CreateDirectoryA("C:\\Program Files\\Pocket",0) || !CopyFileA(name,DEST,1))return 17;
        if(RegSetValueExA(key,"Number",0,4,&value,4))return 18;
    }else{
        if(lstrcmpiA(name,DEST) || GetFileAttributesA(MARK)==0xffffffff)return 19;
        U saved=0;
        if(RegQueryValueExA(key,"Number",0,0,&saved,&n) || saved!=value)return 20;
    }
    RegCloseKey(key);
    Handle file=CreateFileA(MARK,0x40000000,0,0,2,128,0);
    if(file==~0ULL || !WriteFile(file,install?"SETUP":"SAVED",5,&n,0)||n!=5||!CloseHandle(file))return 21;
    if(MessageBoxA(0,install?"Installed. Offline checks passed.":"Restored. Offline checks passed.","my_vm",0)!=1)return 22;
    return 0;
}
void entry(void){ExitProcess(test());}
