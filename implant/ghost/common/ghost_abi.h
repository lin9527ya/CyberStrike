/*
 * Shared wire/layout contract for the native Ghost chain:
 *   Stage-0 (native Windows PE) -> sealed Stage-1 (native PE image mapped in
 *   memory, W^X) -> sealed Ghost core reflectively mapped and executed in
 *   memory (no temporary executable on disk).
 *
 * All integers are little-endian; structs are packed so the Go builder
 * (internal/ghostbuild) and the C loader agree byte-for-byte.
 */
#ifndef CYBERSTRIKE_GHOST_ABI_H
#define CYBERSTRIKE_GHOST_ABI_H

#include <stdint.h>
#include <windows.h>
#include <bcrypt.h>

#define CS_GHOST_PKG_MAGIC "CSGHOST1"
#define CS_GHOST_FOOTER_MAGIC "CSGHOSTF"
#define CS_GHOST_PKG_VERSION 1u
#define CS_GHOST_AAD_STAGE1 "cyberstrike:stage1"
#define CS_GHOST_AAD_CORE "cyberstrike:stage2"
#define CS_GHOST_NONCE_LEN 12u
#define CS_GHOST_TAG_LEN 16u
#define CS_GHOST_MAX_PACKAGE (256ULL << 20)

#pragma pack(push, 1)
typedef struct ghost_pkg_header {
    unsigned char magic[8]; /* CS_GHOST_PKG_MAGIC */
    uint32_t version;       /* CS_GHOST_PKG_VERSION */
    uint32_t flags;         /* reserved, 0 */
    uint64_t stage1_off;    /* relative to package start */
    uint64_t stage1_len;    /* [nonce12][tag16][ciphertext] */
    uint64_t core_off;      /* relative to package start */
    uint64_t core_len;      /* [nonce12][tag16][ciphertext] */
    uint32_t reserved0;
    uint32_t reserved1;
} ghost_pkg_header_t;

typedef struct ghost_pkg_footer {
    unsigned char magic[8]; /* CS_GHOST_FOOTER_MAGIC */
    uint64_t pkg_offset;    /* file offset of the package header */
    uint64_t pkg_size;      /* header + sealed stage1 + sealed core */
    uint32_t version;       /* CS_GHOST_PKG_VERSION */
    uint32_t reserved;
} ghost_pkg_footer_t;
#pragma pack(pop)

/* Function table handed to the in-memory Stage-1 so it can be linked without
 * any import table or CRT (freestanding DLL mapped by Stage-0). */
typedef struct ghost_stage1_api {
    void *(*VirtualAlloc)(LPVOID, SIZE_T, DWORD, DWORD);
    BOOL (*VirtualFree)(LPVOID, SIZE_T, DWORD);
    LONG (*BCryptOpenAlgorithmProvider)(BCRYPT_ALG_HANDLE *, LPCWSTR, LPCWSTR, ULONG);
    LONG (*BCryptSetProperty)(BCRYPT_ALG_HANDLE, LPCWSTR, PUCHAR, ULONG, ULONG);
    LONG (*BCryptGenerateSymmetricKey)(BCRYPT_ALG_HANDLE, BCRYPT_KEY_HANDLE *, PUCHAR, ULONG, PUCHAR, ULONG, ULONG);
    LONG (*BCryptDecrypt)(BCRYPT_KEY_HANDLE, PUCHAR, ULONG, PVOID, PUCHAR, ULONG, PUCHAR, ULONG, ULONG *, ULONG);
    LONG (*BCryptDestroyKey)(BCRYPT_KEY_HANDLE);
    LONG (*BCryptCloseAlgorithmProvider)(BCRYPT_ALG_HANDLE, ULONG);
    DWORD (*GetTempPathW)(DWORD, LPWSTR);
    UINT (*GetTempFileNameW)(LPCWSTR, LPCWSTR, UINT, LPWSTR);
    HANDLE (*CreateFileW)(LPCWSTR, DWORD, DWORD, LPSECURITY_ATTRIBUTES, DWORD, DWORD, HANDLE);
    BOOL (*WriteFile)(HANDLE, LPCVOID, DWORD, LPDWORD, LPOVERLAPPED);
    BOOL (*FlushFileBuffers)(HANDLE);
    BOOL (*CloseHandle)(HANDLE);
    BOOL (*DeleteFileW)(LPCWSTR);
    BOOL (*MoveFileExW)(LPCWSTR, LPCWSTR, DWORD);
    BOOL (*CreateProcessW)(LPCWSTR, LPWSTR, LPSECURITY_ATTRIBUTES, LPSECURITY_ATTRIBUTES, BOOL, DWORD, LPVOID, LPCWSTR, LPSTARTUPINFOW, LPPROCESS_INFORMATION);
    DWORD (*GetLastError)(void);
    /* Added for Drip Loading: delays between chunked writes. */
    void (*Sleep)(DWORD);
    /* Added for pure-memory reflective PE loading of the Ghost core. */
    BOOL (*VirtualProtect)(LPVOID, SIZE_T, DWORD, PDWORD);
    BOOL (*FlushInstructionCache)(HANDLE, LPCVOID, SIZE_T);
    HMODULE (*LoadLibraryA)(LPCSTR);
    FARPROC (*GetProcAddress)(HMODULE, LPCSTR);
    HANDLE (*CreateThread)(LPSECURITY_ATTRIBUTES, SIZE_T, LPTHREAD_START_ROUTINE, LPVOID, DWORD, LPDWORD);
    HANDLE (*GetCurrentProcess)(void);
    SIZE_T (*VirtualQuery)(LPCVOID, PMEMORY_BASIC_INFORMATION, SIZE_T);
} ghost_stage1_api_t;

typedef struct ghost_stage1_request {
    const unsigned char *core_blob; /* sealed Go Ghost core in package memory */
    uint64_t core_len;
    const unsigned char *core_key;  /* 32-byte K2 derived by Stage-0 */
    uint32_t flags;
    uint32_t reserved;
} ghost_stage1_request_t;

typedef int (*ghost_stage1_entry_t)(const ghost_stage1_api_t *api, const ghost_stage1_request_t *req);

#endif
