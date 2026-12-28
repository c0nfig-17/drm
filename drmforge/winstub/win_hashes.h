/* Hashes ror13 precalculados (generado por scripts/gen_hashes.py).
 * Evita que nombres de módulo/API aparezcan como literales. */
#ifndef DRMF_WIN_HASHES_H
#define DRMF_WIN_HASHES_H

/* módulos (nombre en MAYÚSCULAS) */
#define DRMF_H_MOD_NTDLL_DLL         0xad74dbf2u
#define DRMF_H_MOD_KERNEL32_DLL      0x6e2bca17u

/* exports ntdll (sensible a mayúsculas) */
#define DRMF_H_NtQueryInformationProcess  0xb10fd839u
#define DRMF_H_NtGetContextThread         0xe935e393u

/* exports kernel32 */
#define DRMF_H_IsDebuggerPresent          0xa36dc676u
#define DRMF_H_CheckRemoteDebuggerPresent 0x43af7d80u
#define DRMF_H_LoadLibraryA               0xec0e4e8eu
#define DRMF_H_GetProcAddress             0x7c0dfcaau

#endif
