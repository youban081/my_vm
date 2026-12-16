// Synthetic compatibility probe. Only the guest loads the DLL or runs the EXE.
typedef unsigned U;
typedef unsigned long long H;
#ifdef BUILD_COMPANION
U answer(void){return 126536;}
int dll_entry(H module,U reason,void *reserved){
    (void)module;(void)reason;(void)reserved;
    return 1;
}
#else
extern H LoadLibraryA(const char*);
extern U (*GetProcAddress(H,const char*))(void);
extern int FreeLibrary(H);
extern void ExitProcess(U);
extern U GetLastError(void);
extern U GetModuleFileNameW(void*,unsigned short*,U);
extern int lstrcmpiW(const unsigned short*,const unsigned short*);
extern int CreateDirectoryW(const unsigned short*,void*);
extern int CopyFileW(const unsigned short*,const unsigned short*,int);
extern H CreateFileA(const char*,U,U,void*,U,U,void*);
extern H CreateFileW(const unsigned short*,U,U,void*,U,U,void*);
extern int ReadFile(H,void*,U,U*,void*);
extern int WriteFile(H,const void*,U,U*,void*);
extern int CloseHandle(H);
extern int GetSystemMetrics(int);
extern int WSAStartup(unsigned short,void*);
extern H socket(int,int,int);
extern int WSACleanup(void);
extern U GetFileAttributesA(const char*);
#define DEST L"C:\\한글 앱\\실행.exe"
static U test(void){
    char wsa[512];
    if(WSAStartup(0x202,wsa))return 11;
    if(socket(2,1,6)!=~0ULL || socket(23,1,6)!=~0ULL || socket(2,2,17)!=~0ULL || socket(23,2,17)!=~0ULL)return 12;
    WSACleanup();
    if(GetFileAttributesA("Z:\\dev\\vda")!=0xffffffff || GetFileAttributesA("Z:\\dev\\kvm")!=0xffffffff ||
       GetFileAttributesA("Z:\\home")!=0xffffffff || GetFileAttributesA("Z:\\dev\\loop0")!=0xffffffff)return 13;
    unsigned short name[260];
    if(!GetModuleFileNameW(0,name,260))return 14;
    int first=!lstrcmpiW(name,L"C:\\VM-Input.exe");
    if(!first && lstrcmpiW(name,DEST))return 15;
    H dll=LoadLibraryA("pocket-math.dll");
    if(!dll)return 16;
    U (*answer)(void)=GetProcAddress(dll,"answer");
    if(!answer || answer()!=126536 || !FreeLibrary(dll))return 17;
    U data=0,n=0;
    H f=CreateFileA("settings.dat",0x80000000,0,0,3,128,0);
    if(f==~0ULL || !ReadFile(f,&data,4,&n,0) || n!=4 || !CloseHandle(f))return 18;
    int wide=first && data==126536U;
    if(GetSystemMetrics(0)!=(wide?960:480) || GetSystemMetrics(1)!=(wide?640:320))return 22;
    if(first && data==126539U)return 0;
    if(data!=(first?126536U:126537U))return 19;
    if(first){
        if(!CreateDirectoryW(L"C:\\한글 앱",0))return 30+(GetLastError()%60);
        if(!CopyFileW(name,DEST,1))return 90+(GetLastError()%60);
        if(!CopyFileW(L"pocket-math.dll",L"C:\\한글 앱\\pocket-math.dll",1))return 150+(GetLastError()%60);
    }
    ++data;
    f=CreateFileW(first?L"C:\\한글 앱\\settings.dat":L"settings.dat",0x40000000,0,0,2,128,0);
    if(f==~0ULL || !WriteFile(f,&data,4,&n,0) || n!=4 || !CloseHandle(f))return 21;
    return 0;
}
void entry(void){ExitProcess(test());}
#endif
