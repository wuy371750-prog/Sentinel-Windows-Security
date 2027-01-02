/*
 * sentinel_drv.c —— 进阶版 Windows Filesystem Minifilter 驱动骨架（仅审计模式 / fail-open）
 *
 * 新增特性（相对 0.3）：
 *   1. 记录已连接的用户态服务 PID (g_ClientPid)，在 PreCreate 中直接跳过自身请求，避免重入死锁。
 *   2. 仅对可执行文件与脚本扩展名发送扫描事件，大幅降低磁盘 I/O 与 IPC 噪音。
 *   3. 预留 PsSetCreateProcessNotifyRoutineEx 进程创建监控开关 (SENTINEL_ENABLE_PROCESS_NOTIFY)。
 *
 * 警告：仅供在开启 test signing 且做好快照的 Windows 虚拟机中调试。
 */
#include <fltKernel.h>
#include <dontuse.h>
#include "sentinel_protocol.h"

#define SENTINEL_POOL_TAG 'tnS!'
#define SENTINEL_ENABLE_PROCESS_NOTIFY 0

static PFLT_FILTER g_FilterHandle = NULL;
static PFLT_PORT   g_ServerPort   = NULL;
static PFLT_PORT   g_ClientPort   = NULL;
static ULONG       g_ClientPid    = 0;

static NTSTATUS SentinelUnload(_In_ FLT_FILTER_UNLOAD_FLAGS Flags);
static NTSTATUS SentinelPortConnect(
    _In_ PFLT_PORT ClientPort,
    _In_opt_ PVOID ServerPortCookie,
    _In_reads_bytes_opt_(SizeOfContext) PVOID ConnectionContext,
    _In_ ULONG SizeOfContext,
    _Outptr_result_maybenull_ PVOID *ConnectionCookie
);
static VOID SentinelPortDisconnect(_In_opt_ PVOID ConnectionCookie);
static FLT_PREOP_CALLBACK_STATUS SentinelPreCreate(
    _Inout_ PFLT_CALLBACK_DATA Data,
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _Flt_CompletionContext_Outptr_ PVOID *CompletionContext
);

static const FLT_OPERATION_REGISTRATION g_Callbacks[] = {
    { IRP_MJ_CREATE, 0, SentinelPreCreate, NULL },
    { IRP_MJ_OPERATION_END }
};

static const FLT_REGISTRATION g_FilterRegistration = {
    sizeof(FLT_REGISTRATION),
    FLT_REGISTRATION_VERSION,
    0,
    NULL,
    g_Callbacks,
    SentinelUnload,
    NULL, NULL, NULL, NULL, NULL, NULL, NULL
};

static BOOLEAN SentinelIsInterestingExtension(_In_ PCUNICODE_STRING Ext) {
    static const UNICODE_STRING kExts[] = {
        RTL_CONSTANT_STRING(L"exe"),
        RTL_CONSTANT_STRING(L"dll"),
        RTL_CONSTANT_STRING(L"sys"),
        RTL_CONSTANT_STRING(L"scr"),
        RTL_CONSTANT_STRING(L"ps1"),
        RTL_CONSTANT_STRING(L"bat"),
        RTL_CONSTANT_STRING(L"cmd"),
        RTL_CONSTANT_STRING(L"vbs"),
        RTL_CONSTANT_STRING(L"js"),
        RTL_CONSTANT_STRING(L"msi"),
        RTL_CONSTANT_STRING(L"zip"),
        RTL_CONSTANT_STRING(L"jar"),
    };
    if (Ext == NULL || Ext->Length == 0 || Ext->Buffer == NULL) {
        return FALSE;
    }
    for (ULONG i = 0; i < RTL_NUMBER_OF(kExts); ++i) {
        if (RtlEqualUnicodeString(Ext, &kExts[i], TRUE)) {
            return TRUE;
        }
    }
    return FALSE;
}

static NTSTATUS SentinelPortConnect(
    _In_ PFLT_PORT ClientPort,
    _In_opt_ PVOID ServerPortCookie,
    _In_reads_bytes_opt_(SizeOfContext) PVOID ConnectionContext,
    _In_ ULONG SizeOfContext,
    _Outptr_result_maybenull_ PVOID *ConnectionCookie
) {
    UNREFERENCED_PARAMETER(ServerPortCookie);
    UNREFERENCED_PARAMETER(ConnectionContext);
    UNREFERENCED_PARAMETER(SizeOfContext);
    UNREFERENCED_PARAMETER(ConnectionCookie);

    if (g_ClientPort != NULL) {
        return STATUS_CONNECTION_REFUSED;
    }
    g_ClientPort = ClientPort;
    g_ClientPid  = HandleToULong(PsGetCurrentProcessId());
    return STATUS_SUCCESS;
}

static VOID SentinelPortDisconnect(_In_opt_ PVOID ConnectionCookie) {
    UNREFERENCED_PARAMETER(ConnectionCookie);
    g_ClientPid = 0;
    if (g_ClientPort != NULL) {
        FltCloseClientPort(g_FilterHandle, &g_ClientPort);
        g_ClientPort = NULL;
    }
}

#if SENTINEL_ENABLE_PROCESS_NOTIFY
static VOID SentinelProcessNotify(
    _Inout_ PEPROCESS Process,
    _In_ HANDLE ProcessId,
    _Inout_opt_ PPS_CREATE_NOTIFY_INFO CreateInfo
) {
    UNREFERENCED_PARAMETER(Process);
    if (CreateInfo == NULL || g_ClientPort == NULL || CreateInfo->ImageFileName == NULL) {
        return;
    }
    if (HandleToULong(ProcessId) == g_ClientPid) {
        return;
    }
    if (CreateInfo->ImageFileName->Length >= SENTINEL_MAX_PATH_CHARS * sizeof(WCHAR)) {
        return;
    }

    SENTINEL_SCAN_REQUEST req;
    RtlZeroMemory(&req, sizeof(req));
    req.Version   = SENTINEL_PROTOCOL_VERSION;
    req.EventType = SENTINEL_EVENT_PROCESS_CREATE;
    req.ProcessId = HandleToULong(ProcessId);
    req.Flags     = SENTINEL_FLAG_AUDIT_ONLY;
    req.PathLen   = CreateInfo->ImageFileName->Length / sizeof(WCHAR);
    RtlCopyMemory(req.Path, CreateInfo->ImageFileName->Buffer, CreateInfo->ImageFileName->Length);

    SENTINEL_SCAN_REPLY reply;
    ULONG replyLen = sizeof(reply);
    LARGE_INTEGER timeout;
    timeout.QuadPart = -500 * 10000LL;
    (VOID)FltSendMessage(g_FilterHandle, &g_ClientPort, &req, sizeof(req), &reply, &replyLen, &timeout);
}
#endif

static FLT_PREOP_CALLBACK_STATUS SentinelPreCreate(
    _Inout_ PFLT_CALLBACK_DATA Data,
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _Flt_CompletionContext_Outptr_ PVOID *CompletionContext
) {
    UNREFERENCED_PARAMETER(FltObjects);
    UNREFERENCED_PARAMETER(CompletionContext);

    if (g_ClientPort == NULL || KeGetCurrentIrql() > APC_LEVEL) {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }
    if (Data->RequestorMode == KernelMode) {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }
    // 关键：跳过 sentinel-svc 自身发起的文件打开，防止递归扫描死锁！
    ULONG reqPid = FltGetRequestorProcessId(Data);
    if (g_ClientPid != 0 && reqPid == g_ClientPid) {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }

    PFLT_FILE_NAME_INFORMATION nameInfo = NULL;
    NTSTATUS status = FltGetFileNameInformation(
        Data,
        FLT_FILE_NAME_NORMALIZED | FLT_FILE_NAME_QUERY_DEFAULT,
        &nameInfo
    );
    if (!NT_SUCCESS(status)) {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }

    status = FltParseFileNameInformation(nameInfo);
    if (NT_SUCCESS(status) &&
        SentinelIsInterestingExtension(&nameInfo->Extension) &&
        nameInfo->Name.Length > 0 &&
        nameInfo->Name.Length < SENTINEL_MAX_PATH_CHARS * sizeof(WCHAR)) {

        SENTINEL_SCAN_REQUEST req;
        RtlZeroMemory(&req, sizeof(req));
        req.Version   = SENTINEL_PROTOCOL_VERSION;
        req.EventType = SENTINEL_EVENT_FILE_CREATE;
        req.ProcessId = reqPid;
        req.Flags     = SENTINEL_FLAG_AUDIT_ONLY;
        req.PathLen   = nameInfo->Name.Length / sizeof(WCHAR);
        RtlCopyMemory(req.Path, nameInfo->Name.Buffer, nameInfo->Name.Length);

        SENTINEL_SCAN_REPLY reply;
        ULONG replyLen = sizeof(reply);
        LARGE_INTEGER timeout;
        // 500ms 超时放行（fail-open），防止用户态卡顿拖死文件系统
        timeout.QuadPart = -500 * 10000LL;

        (VOID)FltSendMessage(
            g_FilterHandle,
            &g_ClientPort,
            &req,
            sizeof(req),
            &reply,
            &replyLen,
            &timeout
        );
    }

    FltReleaseFileNameInformation(nameInfo);
    return FLT_PREOP_SUCCESS_NO_CALLBACK;
}

static NTSTATUS SentinelUnload(_In_ FLT_FILTER_UNLOAD_FLAGS Flags) {
    UNREFERENCED_PARAMETER(Flags);
#if SENTINEL_ENABLE_PROCESS_NOTIFY
    (VOID)PsSetCreateProcessNotifyRoutineEx(SentinelProcessNotify, TRUE);
#endif
    if (g_ServerPort != NULL) {
        FltCloseCommunicationPort(g_ServerPort);
        g_ServerPort = NULL;
    }
    if (g_FilterHandle != NULL) {
        FltUnregisterFilter(g_FilterHandle);
        g_FilterHandle = NULL;
    }
    return STATUS_SUCCESS;
}

NTSTATUS DriverEntry(_In_ PDRIVER_OBJECT DriverObject, _In_ PUNICODE_STRING RegistryPath) {
    UNREFERENCED_PARAMETER(RegistryPath);

    NTSTATUS status = FltRegisterFilter(DriverObject, &g_FilterRegistration, &g_FilterHandle);
    if (!NT_SUCCESS(status)) {
        return status;
    }

    PSECURITY_DESCRIPTOR sd = NULL;
    status = FltBuildDefaultSecurityDescriptor(&sd, FLT_PORT_ALL_ACCESS);
    if (NT_SUCCESS(status)) {
        UNICODE_STRING portName;
        RtlInitUnicodeString(&portName, SENTINEL_PORT_NAME);

        OBJECT_ATTRIBUTES oa;
        InitializeObjectAttributes(&oa, &portName, OBJ_KERNEL_HANDLE | OBJ_CASE_INSENSITIVE, NULL, sd);

        status = FltCreateCommunicationPort(
            g_FilterHandle,
            &g_ServerPort,
            &oa,
            NULL,
            SentinelPortConnect,
            SentinelPortDisconnect,
            NULL,
            1
        );
        FltFreeSecurityDescriptor(sd);
    }

#if SENTINEL_ENABLE_PROCESS_NOTIFY
    if (NT_SUCCESS(status)) {
        status = PsSetCreateProcessNotifyRoutineEx(SentinelProcessNotify, FALSE);
    }
#endif

    if (NT_SUCCESS(status)) {
        status = FltStartFiltering(g_FilterHandle);
    }

    if (!NT_SUCCESS(status)) {
#if SENTINEL_ENABLE_PROCESS_NOTIFY
        (VOID)PsSetCreateProcessNotifyRoutineEx(SentinelProcessNotify, TRUE);
#endif
        if (g_ServerPort != NULL) {
            FltCloseCommunicationPort(g_ServerPort);
            g_ServerPort = NULL;
        }
        FltUnregisterFilter(g_FilterHandle);
        g_FilterHandle = NULL;
    }
    return status;
}
