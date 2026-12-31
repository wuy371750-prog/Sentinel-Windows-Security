#pragma once

#ifdef _KERNEL_MODE
#include <ntdef.h>
#else
#include <stdint.h>
#endif

#define SENTINEL_PROTOCOL_VERSION  1
#define SENTINEL_PORT_NAME         L"\\SentinelFilterPort"
#define SENTINEL_MAX_PATH_CHARS    520

#define SENTINEL_EVENT_FILE_CREATE         1
#define SENTINEL_EVENT_FILE_WRITE_CLEANUP  2
#define SENTINEL_EVENT_PROCESS_CREATE      3

#define SENTINEL_FLAG_AUDIT_ONLY   0x00000001u

#define SENTINEL_VERDICT_ALLOW     0
#define SENTINEL_VERDICT_LOG_ONLY  1
#define SENTINEL_VERDICT_BLOCK     2

typedef struct _SENTINEL_SCAN_REQUEST {
    unsigned int   Version;
    unsigned int   EventType;
    unsigned int   ProcessId;
    unsigned int   Flags;
    unsigned int   PathLen;
    unsigned int   Reserved;
    unsigned short Path[SENTINEL_MAX_PATH_CHARS];
} SENTINEL_SCAN_REQUEST, *PSENTINEL_SCAN_REQUEST;

typedef struct _SENTINEL_SCAN_REPLY {
    unsigned int Version;
    unsigned int Verdict;
    unsigned int ReasonCode;
    unsigned int Reserved;
} SENTINEL_SCAN_REPLY, *PSENTINEL_SCAN_REPLY;

#if defined(__cplusplus) || defined(_Static_assert)
#ifdef __cplusplus
static_assert(sizeof(SENTINEL_SCAN_REQUEST) == 1064, "ScanRequest size mismatch with Rust");
static_assert(sizeof(SENTINEL_SCAN_REPLY) == 16, "ScanReply size mismatch with Rust");
#else
_Static_assert(sizeof(SENTINEL_SCAN_REQUEST) == 1064, "ScanRequest size mismatch with Rust");
_Static_assert(sizeof(SENTINEL_SCAN_REPLY) == 16, "ScanReply size mismatch with Rust");
#endif
#endif
