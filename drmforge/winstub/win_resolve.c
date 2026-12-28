/* Resolución por PEB/exports. Windows x64 (mingw). */
#include <windows.h>
#include "win_resolve.h"
#include "win_obf.h"

/* Estructuras PEB/LDR (campos que usamos), con nombres propios para no chocar
 * con winternl.h. */
typedef struct _DRMF_UNICODE_STRING {
    USHORT Length;
    USHORT MaximumLength;
    PWSTR Buffer;
} DRMF_UNICODE_STRING;

typedef struct _DRMF_LDR_ENTRY {
    LIST_ENTRY InLoadOrderLinks;
    LIST_ENTRY InMemoryOrderLinks;
    LIST_ENTRY InInitializationOrderLinks;
    PVOID DllBase;
    PVOID EntryPoint;
    ULONG SizeOfImage;
    DRMF_UNICODE_STRING FullDllName;
    DRMF_UNICODE_STRING BaseDllName;
} DRMF_LDR_ENTRY;

typedef struct _DRMF_PEB_LDR_DATA {
    ULONG Length;
    BOOLEAN Initialized;
    PVOID SsHandle;
    LIST_ENTRY InLoadOrderModuleList;
    LIST_ENTRY InMemoryOrderModuleList;
    LIST_ENTRY InInitializationOrderModuleList;
} DRMF_PEB_LDR_DATA;

typedef struct _DRMF_PEB {
    BYTE InheritedAddressSpace;
    BYTE ReadImageFileExecOptions;
    BYTE BeingDebugged;
    BYTE BitField;
    PVOID Mutant;
    PVOID ImageBaseAddress;
    DRMF_PEB_LDR_DATA *Ldr;
    /* ... resto no necesario; NtGlobalFlag está en offset 0xBC (x64) */
} DRMF_PEB;

#define DRMF_NTGLOBALFLAG_OFFSET 0xBC

static DRMF_PEB *drmf_peb(void) {
    /* PEB: gs:[0x60] en x64, fs:[0x30] en x86. ASM inline para evitar el
     * falso positivo -Warray-bounds del intrínseco __readgsqword en mingw. */
    void *p;
#if defined(_WIN64)
    __asm__ __volatile__("movq %%gs:0x60, %0" : "=r"(p));
#else
    __asm__ __volatile__("movl %%fs:0x30, %0" : "=r"(p));
#endif
    return (DRMF_PEB *)p;
}

int drmf_peb_being_debugged(void) {
    return (int)drmf_peb()->BeingDebugged;
}

void drmf_set_peb_image_base(void *base) {
    drmf_peb()->ImageBaseAddress = base;
}

unsigned long drmf_peb_ntglobalflag(void) {
    BYTE *p = (BYTE *)drmf_peb();
    return *(ULONG *)(p + DRMF_NTGLOBALFLAG_OFFSET);
}

/* hash de un nombre de módulo wide (toma el byte bajo, en MAYÚSCULAS). */
static uint32_t hash_base_name(const DRMF_UNICODE_STRING *u) {
    uint32_t h = 0;
    int n = u->Length / 2;
    for (int i = 0; i < n; i++) {
        WCHAR c = u->Buffer[i];
        if (c >= L'a' && c <= L'z') c -= 32;
        /* ror13 + byte bajo (los nombres de módulo del sistema son ASCII) */
        h = (h >> 13) | (h << 19);
        h += (uint8_t)(c & 0xff);
    }
    return h;
}

void *drmf_get_module(uint32_t module_hash_upper) {
    DRMF_PEB *peb = drmf_peb();
    if (!peb || !peb->Ldr) return NULL;
    LIST_ENTRY *head = &peb->Ldr->InLoadOrderModuleList;
    for (LIST_ENTRY *cur = head->Flink; cur && cur != head; cur = cur->Flink) {
        DRMF_LDR_ENTRY *e = CONTAINING_RECORD(cur, DRMF_LDR_ENTRY, InLoadOrderLinks);
        if (!e->DllBase) continue;
        if (hash_base_name(&e->BaseDllName) == module_hash_upper)
            return e->DllBase;
    }
    return NULL;
}

int drmf_any_module_matches(const uint32_t *hashes, int n) {
    DRMF_PEB *peb = drmf_peb();
    if (!peb || !peb->Ldr) return 0;
    LIST_ENTRY *head = &peb->Ldr->InLoadOrderModuleList;
    for (LIST_ENTRY *cur = head->Flink; cur && cur != head; cur = cur->Flink) {
        DRMF_LDR_ENTRY *e = CONTAINING_RECORD(cur, DRMF_LDR_ENTRY, InLoadOrderLinks);
        if (!e->DllBase) continue;
        uint32_t h = hash_base_name(&e->BaseDllName);
        for (int i = 0; i < n; i++)
            if (h == hashes[i]) return 1;
    }
    return 0;
}

static int wstr_contains_ci(const WCHAR *hay, int haylen, const char *needle) {
    int nl = 0;
    while (needle[nl]) nl++;
    if (nl == 0) return 0;
    for (int i = 0; i + nl <= haylen; i++) {
        int j = 0;
        for (; j < nl; j++) {
            char a = (char)(hay[i + j] & 0xff);
            char b = needle[j];
            if (a >= 'A' && a <= 'Z') a += 32;
            if (b >= 'A' && b <= 'Z') b += 32;
            if (a != b) break;
        }
        if (j == nl) return 1;
    }
    return 0;
}

int drmf_any_module_contains(const char *needle_ascii) {
    DRMF_PEB *peb = drmf_peb();
    if (!peb || !peb->Ldr) return 0;
    LIST_ENTRY *head = &peb->Ldr->InLoadOrderModuleList;
    for (LIST_ENTRY *cur = head->Flink; cur && cur != head; cur = cur->Flink) {
        DRMF_LDR_ENTRY *e = CONTAINING_RECORD(cur, DRMF_LDR_ENTRY, InLoadOrderLinks);
        if (!e->DllBase || !e->BaseDllName.Buffer) continue;
        if (wstr_contains_ci(e->BaseDllName.Buffer, e->BaseDllName.Length / 2, needle_ascii))
            return 1;
    }
    return 0;
}

void *drmf_get_proc(void *module_base, uint32_t name_hash) {
    if (!module_base) return NULL;
    BYTE *b = (BYTE *)module_base;
    IMAGE_DOS_HEADER *dos = (IMAGE_DOS_HEADER *)b;
    if (dos->e_magic != IMAGE_DOS_SIGNATURE) return NULL;
    IMAGE_NT_HEADERS *nt = (IMAGE_NT_HEADERS *)(b + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE) return NULL;
    IMAGE_DATA_DIRECTORY *dir =
        &nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT];
    DWORD expRva = dir->VirtualAddress;
    DWORD expSize = dir->Size;
    if (!expRva) return NULL;
    IMAGE_EXPORT_DIRECTORY *ed = (IMAGE_EXPORT_DIRECTORY *)(b + expRva);
    DWORD *names = (DWORD *)(b + ed->AddressOfNames);
    WORD *ords = (WORD *)(b + ed->AddressOfNameOrdinals);
    DWORD *funcs = (DWORD *)(b + ed->AddressOfFunctions);
    for (DWORD i = 0; i < ed->NumberOfNames; i++) {
        const char *nm = (const char *)(b + names[i]);
        if (drmf_hash_ascii(nm) != name_hash) continue;
        WORD ord = ords[i];
        DWORD funcRva = funcs[ord];
        BYTE *addr = b + funcRva;
        /* forwarder: el RVA cae dentro del directorio de export -> "DLL.Func" */
        if (funcRva >= expRva && funcRva < expRva + expSize) {
            char fwd[128];
            int k = 0;
            while (((char *)addr)[k] && k < (int)sizeof(fwd) - 1) {
                fwd[k] = ((char *)addr)[k];
                k++;
            }
            fwd[k] = '\0';
            char *dot = fwd;
            while (*dot && *dot != '.') dot++;
            if (*dot != '.') return NULL;
            *dot = '\0';
            /* nombre de módulo -> hash en mayúsculas (añadir ".dll") */
            char modname[160];
            int mi = 0;
            for (; fwd[mi] && mi < 150; mi++) modname[mi] = fwd[mi];
            modname[mi++] = '.'; modname[mi++] = 'd';
            modname[mi++] = 'l'; modname[mi++] = 'l'; modname[mi] = '\0';
            void *fm = drmf_get_module(drmf_hash_ascii_upper(modname));
            if (!fm) return NULL;
            return drmf_get_proc(fm, drmf_hash_ascii(dot + 1));
        }
        return (void *)addr;
    }
    return NULL;
}
