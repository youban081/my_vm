// Synthetic 32-bit PE32 WoW64 probe. Never executed on the host; runs only inside KVM.
#define API __attribute__((stdcall))
typedef unsigned U;
typedef U H;
_Static_assert(sizeof(void *) == 4, "PE32 build required");

#ifdef BUILD_COMPANION
U __attribute__((cdecl)) answer32(void) { return 326536U; }
int API dll_entry(H module, U reason, void *reserved) {
    (void)module; (void)reason; (void)reserved;
    return 1;
}
#else
extern H API LoadLibraryA(const char *);
extern void *API GetProcAddress(H, const char *);
extern int API FreeLibrary(H);
extern void API ExitProcess(U);
extern U API GetLastError(void);
extern U API GetModuleFileNameW(H, unsigned short *, U);
extern int API lstrcmpiW(const unsigned short *, const unsigned short *);
extern int API CreateDirectoryW(const unsigned short *, void *);
extern int API CopyFileW(const unsigned short *, const unsigned short *, int);
extern H API CreateFileA(const char *, U, U, void *, U, U, H);
extern H API CreateFileW(const unsigned short *, U, U, void *, U, U, H);
extern int API ReadFile(H, void *, U, U *, void *);
extern int API WriteFile(H, const void *, U, U *, void *);
extern int API CloseHandle(H);
extern int API GetSystemMetrics(int);
extern int API WSAStartup(unsigned short, void *);
extern U API ws_socket(int, int, int) __asm__("_socket");
extern int API WSACleanup(void);
extern U API GetFileAttributesA(const char *);
extern int API RegCreateKeyExA(H, const char *, U, void *, U, U, void *, H *, void *);
extern int API RegSetValueExA(H, const char *, U, U, const void *, U);
extern int API RegQueryValueExA(H, const char *, U *, U *, void *, U *);
extern int API RegCloseKey(H);
extern H API CreateWindowExA(U, const char *, const char *, U, int, int, int, int, H, H, H, void *);
extern int API ShowWindow(H, int);
extern int API UpdateWindow(H);
extern int API GetMessageA(void *, H, U, U);
extern int API DispatchMessageA(const void *);
extern int API DefWindowProcA(H, U, U, int);
extern unsigned short API RegisterClassA(const void *);
extern void API PostQuitMessage(int);
extern int API FillRect(H, const int *, H);
extern H API BeginPaint(H, void *);
extern int API EndPaint(H, const void *);
extern H API CreateSolidBrush(U);
extern int API DeleteObject(H);

#define HKCU 0x80000001U
#define DEST_DIR L"C:\\Program Files (x86)\\포켓32"
#define DEST_EXE L"C:\\Program Files (x86)\\포켓32\\앱32.exe"
#define DEST_DLL L"C:\\Program Files (x86)\\포켓32\\pocket32.dll"
#define DEST_CFG L"C:\\Program Files (x86)\\포켓32\\config32.dat"

static int clicked;

static int API wnd_proc(H hwnd, U msg, U wparam, int lparam) {
    if (msg == 0x000fU) { // WM_PAINT
        char ps[64];
        H dc = BeginPaint(hwnd, ps);
        int rc[4] = {0, 0, 480, 320};
        H brush = CreateSolidBrush(0x00e06020U);
        FillRect(dc, rc, brush);
        DeleteObject(brush);
        EndPaint(hwnd, ps);
        return 0;
    }
    if (msg == 0x0201U) { // WM_LBUTTONDOWN
        clicked = 1;
        PostQuitMessage(0);
        return 0;
    }
    if (msg == 0x0002U) { // WM_DESTROY
        PostQuitMessage(0);
        return 0;
    }
    return DefWindowProcA(hwnd, msg, wparam, lparam);
}

static U wait_gui_click(void) {
    struct {
        U style;
        int (API *proc)(H, U, U, int);
        int cls_extra, wnd_extra;
        H instance, icon, cursor, bg;
        const char *menu;
        const char *cls;
    } wc = {0, wnd_proc, 0, 0, 0, 0, 0, 0, 0, "Wow32Probe"};
    if (!RegisterClassA(&wc)) return 51;
    H w = CreateWindowExA(0, "Wow32Probe", "WoW64", 0x90000000U, 0, 0, 480, 320, 0, 0, 0, 0);
    if (!w) return 52;
    ShowWindow(w, 1);
    UpdateWindow(w);
    unsigned msg[7];
    while (GetMessageA(msg, 0, 0, 0) > 0) {
        DispatchMessageA(msg);
    }
    return clicked ? 0 : 53;
}

static U run_probe(void) {
    char wsa[512];
    if (WSAStartup(0x0202, wsa)) return 11;
    if (ws_socket(2, 1, 6) != ~0U || ws_socket(23, 1, 6) != ~0U ||
        ws_socket(2, 2, 17) != ~0U || ws_socket(23, 2, 17) != ~0U) return 12;
    WSACleanup();
    if (GetFileAttributesA("Z:\\dev\\vda") != 0xffffffffU ||
        GetFileAttributesA("Z:\\dev\\kvm") != 0xffffffffU ||
        GetFileAttributesA("Z:\\home") != 0xffffffffU ||
        GetFileAttributesA("Z:\\dev\\loop0") != 0xffffffffU) return 13;

    unsigned short name[260];
    if (!GetModuleFileNameW(0, name, 260)) return 14;
    int first = !lstrcmpiW(name, L"C:\\VM-Input.exe");
    if (!first && lstrcmpiW(name, DEST_EXE)) return 15;

    H dll = LoadLibraryA("pocket32.dll");
    if (!dll) return 16;
    U (__attribute__((cdecl)) *fn)(void) = (U (__attribute__((cdecl)) *)(void))GetProcAddress(dll, "answer32");
    if (!fn || fn() != 326536U || !FreeLibrary(dll)) return 17;

    U data = 0, n = 0;
    H f = CreateFileA("config32.dat", 0x80000000U, 0, 0, 3, 128, 0);
    if (f == ~0U || !ReadFile(f, &data, 4, &n, 0) || n != 4 || !CloseHandle(f)) return 18;

    // Mode 326540: deliberate non-zero exit to verify rollback preserves previous state.
    if (data == 326540U) return 16;

    // Mode 326539: large app probe (no GUI click needed; verify large payload + write marker).
    if (data == 326539U) {
        if (GetSystemMetrics(0) != 480 || GetSystemMetrics(1) != 320) return 22;
        data = 326541U;
        f = CreateFileA("config32.dat", 0x40000000U, 0, 0, 2, 128, 0);
        if (f == ~0U || !WriteFile(f, &data, 4, &n, 0) || n != 4 || !CloseHandle(f)) return 21;
        return 0;
    }

    // Mode 326541: second run of large app verifying persisted update.
    if (data == 326541U) {
        data = 326542U;
        f = CreateFileA("config32.dat", 0x40000000U, 0, 0, 2, 128, 0);
        if (f == ~0U || !WriteFile(f, &data, 4, &n, 0) || n != 4 || !CloseHandle(f)) return 21;
        return 0;
    }

    // Mode 326536 (first install, 960x640) or 326537/326538 (re-run installed 32-bit GUI EXE, 480x320).
    int wide = first && data == 326536U;
    if (GetSystemMetrics(0) != (wide ? 960 : 480) || GetSystemMetrics(1) != (wide ? 640 : 320)) return 22;
    if (first ? data != 326536U : (data != 326537U && data != 326538U)) return 19;

    // Mode 326537 (installed EXE): verify GUI rendering + click + HKCU registry value.
    if (!first) {
        U rc = wait_gui_click();
        if (rc) return rc;
        H key = 0;
        U type = 0, val = 0, sz = 4;
        if (RegCreateKeyExA(HKCU, "Software\\Pocket32", 0, 0, 0, 0x20019U, 0, &key, 0)) return 41;
        if (RegQueryValueExA(key, "Stamp", 0, &type, &val, &sz) || type != 4 || val != 0x3232574fU) {
            RegCloseKey(key);
            return 42;
        }
        RegCloseKey(key);
    } else {
        if (!CreateDirectoryW(DEST_DIR, 0) && GetLastError() != 183U) return 31;
        if (!CopyFileW(name, DEST_EXE, 0)) return 32;
        if (!CopyFileW(L"pocket32.dll", DEST_DLL, 0)) return 33;
        H key = 0;
        U val = 0x3232574fU;
        if (RegCreateKeyExA(HKCU, "Software\\Pocket32", 0, 0, 0, 0x20006U, 0, &key, 0)) return 34;
        if (RegSetValueExA(key, "Stamp", 0, 4, &val, 4)) {
            RegCloseKey(key);
            return 35;
        }
        RegCloseKey(key);
    }

    ++data;
    f = CreateFileW(first ? DEST_CFG : L"config32.dat", 0x40000000U, 0, 0, 2, 128, 0);
    if (f == ~0U || !WriteFile(f, &data, 4, &n, 0) || n != 4 || !CloseHandle(f)) return 21;
    return 0;
}

void entry(void) { ExitProcess(run_probe()); }
#endif
