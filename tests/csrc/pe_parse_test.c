/* Validación portable (Linux/gcc) del parsing PE del loader. Mapea un PE real
 * (headers+secciones) a un buffer de SizeOfImage y ejerce las MISMAS rutinas
 * que win_exec.c/win_resolve.c: tabla de exports por hash (win_obf.c real),
 * descriptores de import y bloques de relocalización. Se contrasta con objdump.
 * Estructuras PE64 según la especificación (las mismas que usa windows.h). */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "win_obf.h"

typedef uint8_t  BYTE;  typedef uint16_t WORD;  typedef uint32_t DWORD;
typedef uint64_t QWORD;

#pragma pack(push, 1)
typedef struct { WORD e_magic; BYTE pad[0x3a]; DWORD e_lfanew; } DOS;
typedef struct {
    WORD Machine, NumberOfSections; DWORD TimeDateStamp, PointerToSymbolTable,
    NumberOfSymbols; WORD SizeOfOptionalHeader, Characteristics;
} FILEH;
typedef struct { DWORD VirtualAddress, Size; } DD;
typedef struct {
    WORD Magic; BYTE MajL, MinL; DWORD SizeOfCode, SizeOfInitData, SizeOfUninitData,
    AddressOfEntryPoint, BaseOfCode; QWORD ImageBase; DWORD SectionAlignment,
    FileAlignment; WORD MajOS, MinOS, MajImg, MinImg, MajSub, MinSub; DWORD Win32Ver,
    SizeOfImage, SizeOfHeaders, CheckSum; WORD Subsystem, DllChar; QWORD StackRes,
    StackCommit, HeapRes, HeapCommit; DWORD LoaderFlags, NumberOfRvaAndSizes;
    DD DataDirectory[16];
} OPT64;
typedef struct { DWORD Signature; FILEH File; OPT64 Opt; } NT64;
typedef struct {
    BYTE Name[8]; DWORD VirtualSize, VirtualAddress, SizeOfRawData, PointerToRawData,
    PtrReloc, PtrLn; WORD NReloc, NLn; DWORD Characteristics;
} SEC;
typedef struct { DWORD Characteristics, TimeDateStamp; WORD Maj, Min;
    DWORD Name, FirstThunk; } IMPDESC;  /* Characteristics == OriginalFirstThunk */
typedef struct { DWORD ExportFlags, TimeDateStamp; WORD Maj, Min; DWORD Name, Base,
    NumberOfFunctions, NumberOfNames, AddressOfFunctions, AddressOfNames,
    AddressOfNameOrdinals; } EXPDIR;
typedef struct { DWORD VirtualAddress, SizeOfBlock; } BASEREL;
#pragma pack(pop)

#define DIR_EXPORT 0
#define DIR_IMPORT 1
#define DIR_BASERELOC 5
#define ORD_FLAG64 0x8000000000000000ULL

static BYTE *map_pe(const char *path, DWORD *image_size) {
    FILE *f = fopen(path, "rb"); if (!f) { perror("open"); exit(2); }
    fseek(f, 0, SEEK_END); long n = ftell(f); fseek(f, 0, SEEK_SET);
    BYTE *raw = malloc(n); if (fread(raw, 1, n, f) != (size_t)n) exit(2); fclose(f);
    DOS *dos = (DOS *)raw;
    NT64 *nt = (NT64 *)(raw + dos->e_lfanew);
    DWORD sz = nt->Opt.SizeOfImage;
    BYTE *base = calloc(1, sz);
    memcpy(base, raw, nt->Opt.SizeOfHeaders);
    SEC *sec = (SEC *)((BYTE *)&nt->Opt + nt->File.SizeOfOptionalHeader);
    for (int i = 0; i < nt->File.NumberOfSections; i++)
        if (sec[i].SizeOfRawData)
            memcpy(base + sec[i].VirtualAddress, raw + sec[i].PointerToRawData,
                   sec[i].SizeOfRawData);
    free(raw);
    *image_size = sz;
    return base;
}

/* réplica de drmf_get_proc (tabla de exports por hash) */
static DWORD resolve_export_rva(BYTE *base, uint32_t name_hash) {
    NT64 *nt = (NT64 *)(base + ((DOS *)base)->e_lfanew);
    DD d = nt->Opt.DataDirectory[DIR_EXPORT];
    if (!d.VirtualAddress) return 0;
    EXPDIR *ed = (EXPDIR *)(base + d.VirtualAddress);
    DWORD *names = (DWORD *)(base + ed->AddressOfNames);
    WORD *ords = (WORD *)(base + ed->AddressOfNameOrdinals);
    DWORD *funcs = (DWORD *)(base + ed->AddressOfFunctions);
    for (DWORD i = 0; i < ed->NumberOfNames; i++) {
        const char *nm = (const char *)(base + names[i]);
        if (drmf_hash_ascii(nm) == name_hash) return funcs[ords[i]];
    }
    return 0;
}

static void dump_imports(BYTE *base) {
    NT64 *nt = (NT64 *)(base + ((DOS *)base)->e_lfanew);
    DD d = nt->Opt.DataDirectory[DIR_IMPORT];
    if (!d.VirtualAddress) { printf("  (sin imports)\n"); return; }
    IMPDESC *imp = (IMPDESC *)(base + d.VirtualAddress);
    for (; imp->Name; imp++) {
        printf("  %s:", (char *)(base + imp->Name));
        DWORD oft = imp->Characteristics ? imp->Characteristics : imp->FirstThunk;
        QWORD *t = (QWORD *)(base + oft);
        int c = 0;
        for (; *t; t++) {
            if (*t & ORD_FLAG64) printf(" #%llu", (unsigned long long)(*t & 0xffff));
            else printf(" %s", (char *)(base + (DWORD)(*t) + 2)); /* salta Hint */
            if (++c % 6 == 0) printf("\n   ");
        }
        printf("\n");
    }
}

static int count_relocs(BYTE *base, DWORD image_size) {
    NT64 *nt = (NT64 *)(base + ((DOS *)base)->e_lfanew);
    DD d = nt->Opt.DataDirectory[DIR_BASERELOC];
    if (!d.VirtualAddress) return 0;
    BASEREL *br = (BASEREL *)(base + d.VirtualAddress);
    BYTE *end = (BYTE *)br + d.Size;
    int total = 0, oob = 0;
    while ((BYTE *)br < end && br->SizeOfBlock) {
        DWORD cnt = (br->SizeOfBlock - sizeof(BASEREL)) / 2;
        WORD *rel = (WORD *)(br + 1);
        for (DWORD j = 0; j < cnt; j++) {
            int type = rel[j] >> 12, off = rel[j] & 0xfff;
            if (type == 0) continue; /* ABSOLUTE padding */
            total++;
            if (br->VirtualAddress + off + 8 > image_size) oob++;
        }
        br = (BASEREL *)((BYTE *)br + br->SizeOfBlock);
    }
    if (oob) { printf("  *** %d relocs fuera de rango ***\n", oob); return -1; }
    return total;
}

int main(int argc, char **argv) {
    if (argc < 2) { fprintf(stderr, "uso: %s <pe> [dll]\n", argv[0]); return 1; }
    DWORD sz;
    BYTE *base = map_pe(argv[1], &sz);
    printf("[%s] SizeOfImage=%u\n", argv[1], sz);
    printf("imports:\n"); dump_imports(base);
    int nr = count_relocs(base, sz);
    printf("relocs DIR64 (en rango): %d\n", nr);
    free(base);

    if (argc >= 3) {
        DWORD sz2; BYTE *d = map_pe(argv[2], &sz2);
        printf("\n[%s] resolución de exports por hash:\n", argv[2]);
        const char *names[] = {"drmf_add", "drmf_mul", "drmf_name"};
        for (int i = 0; i < 3; i++) {
            DWORD rva = resolve_export_rva(d, drmf_hash_ascii(names[i]));
            printf("  %-10s -> RVA 0x%x\n", names[i], rva);
        }
        free(d);
    }
    return 0;
}
