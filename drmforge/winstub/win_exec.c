/* Ejecución del payload PE. Dos vías:
 *   - tempfile: escribe a %TEMP%, CreateProcess, espera, borra (fiable; el
 *     texto en claro es transitorio y se elimina al terminar).
 *   - memory: mapeo manual del PE en el proceso (sin disco). Más fuerte, pero
 *     ejecutar un EXE en el propio proceso tiene casos límite (CRT/TLS/SEH);
 *     requiere validación en Windows real.
 * El montaje en memoria resuelve LoadLibrary/GetProcAddress por hash; la vía
 * tempfile usa APIs Win32 directas (prioriza fiabilidad). */
#include <windows.h>
#include <intrin.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>
#include "win_exec.h"
#include "win_resolve.h"
#include "win_hashes.h"

typedef HMODULE (WINAPI *LoadLibraryA_t)(LPCSTR);
typedef FARPROC (WINAPI *GetProcAddress_t)(HMODULE, LPCSTR);

/* ---------------------------------------------------------------- memoria -- */
static int map_and_run(const unsigned char *image, size_t len) {
    if (len < sizeof(IMAGE_DOS_HEADER)) return -2;
    IMAGE_DOS_HEADER *dos = (IMAGE_DOS_HEADER *)image;
    if (dos->e_magic != IMAGE_DOS_SIGNATURE) return -2;
    IMAGE_NT_HEADERS *nt = (IMAGE_NT_HEADERS *)(image + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE) return -2;
    if (nt->FileHeader.Machine != IMAGE_FILE_MACHINE_AMD64) return -2;

    void *k32 = drmf_get_module(DRMF_H_MOD_KERNEL32_DLL);
    if (!k32) return -3;
    LoadLibraryA_t pLL = (LoadLibraryA_t)drmf_get_proc(k32, DRMF_H_LoadLibraryA);
    GetProcAddress_t pGPA = (GetProcAddress_t)drmf_get_proc(k32, DRMF_H_GetProcAddress);
    if (!pLL || !pGPA) return -3;

    SIZE_T imageSize = nt->OptionalHeader.SizeOfImage;
    ULONGLONG preferred = nt->OptionalHeader.ImageBase;
    BYTE *base = (BYTE *)VirtualAlloc((LPVOID)preferred, imageSize,
                                      MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    if (!base)
        base = (BYTE *)VirtualAlloc(NULL, imageSize, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    if (!base) return -4;
    ULONGLONG delta = (ULONGLONG)base - preferred;

    memcpy(base, image, nt->OptionalHeader.SizeOfHeaders);
    IMAGE_SECTION_HEADER *sec = IMAGE_FIRST_SECTION(nt);
    for (int i = 0; i < nt->FileHeader.NumberOfSections; i++) {
        if (sec[i].SizeOfRawData)
            memcpy(base + sec[i].VirtualAddress,
                   image + sec[i].PointerToRawData, sec[i].SizeOfRawData);
    }
    IMAGE_NT_HEADERS *ntb = (IMAGE_NT_HEADERS *)(base + dos->e_lfanew);

    /* relocalizaciones */
    if (delta != 0) {
        IMAGE_DATA_DIRECTORY rd =
            ntb->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC];
        if (rd.Size) {
            IMAGE_BASE_RELOCATION *br = (IMAGE_BASE_RELOCATION *)(base + rd.VirtualAddress);
            BYTE *endp = (BYTE *)br + rd.Size;
            while ((BYTE *)br < endp && br->SizeOfBlock) {
                DWORD count = (br->SizeOfBlock - sizeof(IMAGE_BASE_RELOCATION)) / sizeof(WORD);
                WORD *rel = (WORD *)(br + 1);
                BYTE *page = base + br->VirtualAddress;
                for (DWORD j = 0; j < count; j++) {
                    int type = rel[j] >> 12, off = rel[j] & 0xfff;
                    if (type == IMAGE_REL_BASED_DIR64)
                        *(ULONGLONG *)(page + off) += delta;
                    else if (type == IMAGE_REL_BASED_HIGHLOW)
                        *(DWORD *)(page + off) += (DWORD)delta;
                    /* IMAGE_REL_BASED_ABSOLUTE (0): nada */
                }
                br = (IMAGE_BASE_RELOCATION *)((BYTE *)br + br->SizeOfBlock);
            }
        }
    }

    /* imports */
    IMAGE_DATA_DIRECTORY idd =
        ntb->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT];
    if (idd.Size) {
        IMAGE_IMPORT_DESCRIPTOR *imp = (IMAGE_IMPORT_DESCRIPTOR *)(base + idd.VirtualAddress);
        for (; imp->Name; imp++) {
            char *dll = (char *)(base + imp->Name);
            HMODULE h = pLL(dll);
            if (!h) return -5;
            DWORD oftRva = imp->OriginalFirstThunk ? imp->OriginalFirstThunk : imp->FirstThunk;
            IMAGE_THUNK_DATA *oft = (IMAGE_THUNK_DATA *)(base + oftRva);
            IMAGE_THUNK_DATA *ft = (IMAGE_THUNK_DATA *)(base + imp->FirstThunk);
            for (; oft->u1.AddressOfData; oft++, ft++) {
                FARPROC fn;
                if (oft->u1.Ordinal & IMAGE_ORDINAL_FLAG)
                    fn = pGPA(h, (LPCSTR)(ULONG_PTR)IMAGE_ORDINAL(oft->u1.Ordinal));
                else {
                    IMAGE_IMPORT_BY_NAME *ibn =
                        (IMAGE_IMPORT_BY_NAME *)(base + oft->u1.AddressOfData);
                    fn = pGPA(h, (LPCSTR)ibn->Name);
                }
                if (!fn) return -5;
                ft->u1.Function = (ULONGLONG)fn;
            }
        }
    }

    /* protecciones por sección */
    for (int i = 0; i < ntb->FileHeader.NumberOfSections; i++) {
        DWORD ch = sec[i].Characteristics, prot, old;
        int x = (ch & IMAGE_SCN_MEM_EXECUTE) != 0;
        int r = (ch & IMAGE_SCN_MEM_READ) != 0;
        int w = (ch & IMAGE_SCN_MEM_WRITE) != 0;
        if (x && w) prot = PAGE_EXECUTE_READWRITE;
        else if (x && r) prot = PAGE_EXECUTE_READ;
        else if (x) prot = PAGE_EXECUTE;
        else if (w) prot = PAGE_READWRITE;
        else if (r) prot = PAGE_READONLY;
        else prot = PAGE_NOACCESS;
        SIZE_T sz = sec[i].Misc.VirtualSize ? sec[i].Misc.VirtualSize : sec[i].SizeOfRawData;
        if (sz) VirtualProtect(base + sec[i].VirtualAddress, sz, prot, &old);
    }
    FlushInstructionCache((HANDLE)(LONG_PTR)-1, base, imageSize);

    /* callbacks TLS */
    IMAGE_DATA_DIRECTORY td = ntb->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_TLS];
    if (td.Size) {
        IMAGE_TLS_DIRECTORY *tls = (IMAGE_TLS_DIRECTORY *)(base + td.VirtualAddress);
        PIMAGE_TLS_CALLBACK *cb = (PIMAGE_TLS_CALLBACK *)(ULONG_PTR)tls->AddressOfCallBacks;
        if (cb)
            for (; *cb; cb++) (*cb)((LPVOID)base, DLL_PROCESS_ATTACH, NULL);
    }

    drmf_set_peb_image_base(base);
    FlushInstructionCache((HANDLE)(LONG_PTR)-1, base, imageSize);

    typedef int (*entry_t)(void);
    entry_t entry = (entry_t)(base + ntb->OptionalHeader.AddressOfEntryPoint);
    return entry(); /* normalmente no retorna (el CRT del payload llama ExitProcess) */
}

/* -------------------------------------------------------------- tempfile -- */
static LPWSTR build_child_cmdline(const WCHAR *exepath) {
    const WCHAR *p = GetCommandLineW();
    if (*p == L'"') { p++; while (*p && *p != L'"') p++; if (*p == L'"') p++; }
    else { while (*p && *p != L' ' && *p != L'\t') p++; }
    while (*p == L' ' || *p == L'\t') p++;
    size_t need = wcslen(exepath) + 4 + wcslen(p) + 1;
    WCHAR *out = (WCHAR *)malloc(need * sizeof(WCHAR));
    if (!out) return NULL;
    _snwprintf(out, need, L"\"%ls\" %ls", exepath, p);
    return out;
}

static int tempfile_run(const unsigned char *image, size_t len) {
    WCHAR dir[MAX_PATH];
    if (!GetTempPathW(MAX_PATH, dir)) return -10;
    WCHAR path[MAX_PATH];
    unsigned long long r = __rdtsc() ^ ((unsigned long long)GetCurrentProcessId() << 32)
                           ^ GetTickCount64();
    _snwprintf(path, MAX_PATH, L"%lsdrmf_%08lx%08lx.exe", dir,
               (unsigned long)(r >> 32), (unsigned long)r);

    HANDLE hf = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS,
                            FILE_ATTRIBUTE_TEMPORARY, NULL);
    if (hf == INVALID_HANDLE_VALUE) return -11;
    DWORD wr = 0;
    if (!WriteFile(hf, image, (DWORD)len, &wr, NULL) || wr != len) {
        CloseHandle(hf); DeleteFileW(path); return -12;
    }
    CloseHandle(hf);

    LPWSTR cl = build_child_cmdline(path);
    STARTUPINFOW si; PROCESS_INFORMATION pi;
    memset(&si, 0, sizeof(si)); si.cb = sizeof(si);
    memset(&pi, 0, sizeof(pi));
    BOOL ok = CreateProcessW(path, cl, NULL, NULL, TRUE, 0, NULL, NULL, &si, &pi);
    if (cl) free(cl);
    if (!ok) { DeleteFileW(path); return -13; }
    WaitForSingleObject(pi.hProcess, INFINITE);
    DWORD code = 0;
    GetExitCodeProcess(pi.hProcess, &code);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    DeleteFileW(path);
    return (int)code;
}

/* ------------------------------------------------------------------ api --- */
int drmf_run_pe(const unsigned char *image, size_t len, int mode, int *used_memory) {
    if (used_memory) *used_memory = 0;
    if (mode == WRUN_TEMPFILE)
        return tempfile_run(image, len);
    if (mode == WRUN_MEMORY) {
        if (used_memory) *used_memory = 1;
        return map_and_run(image, len);
    }
    /* WRUN_MEMORY_THEN_TEMP: solo caemos a temp si el MONTAJE falla (negativo
     * de nuestros códigos -2..-5), nunca tras entrar al payload. */
    int rc = map_and_run(image, len);
    if (rc <= -2 && rc >= -5) return tempfile_run(image, len);
    if (used_memory) *used_memory = 1;
    return rc;
}
