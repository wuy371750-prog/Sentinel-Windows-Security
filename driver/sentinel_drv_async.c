/*
 * sentinel_drv_async_design.c —— Minifilter 异步审计队列参考实现
 *
 * 解决的问题：
 *   旧版 `sentinel_drv.c` 在 `IRP_MJ_CREATE` 里同步调用 `FltSendMessage(..., 500ms)`，
 *   一旦用户态服务繁忙或规则慢，整个系统的文件打开都会被卡住最长 500ms。
 *
 * 改进思路（工业界审计型 Minifilter 常用模式）：
 *   1. PreCreate 回调只做“过滤扩展名 + 跳过自身 PID + 分配固定节点 + 快速入队”，立即放行 I/O（微秒级）。
 *   2. 严格限制队列最大长度（SENTINEL_MAX_QUEUE_DEPTH），队列满时直接丢弃新事件（绝不打爆内核非分页池）。
 *   3. 独立的系统工作线程（PsCreateSystemThread）被 KEVENT 唤醒后，在 PASSIVE_LEVEL 批量出队并调用 FltSendMessage。
 *   4. 驱动卸载时先置 g_Stopping = TRUE、唤醒线程、等待线程退出，再释放剩余队列节点，确保 Driver Verifier 零泄漏。
 *
 * 警告：仅供在开启 test signing 且做好快照的 Windows 虚拟机中学习与编译调试（WDK）。
 */
#include <fltKernel.h>
#include <dontuse.h>
#include "../driver/sentinel_protocol.h"

#define SENTINEL_POOL_TAG       'qSnS'
#define SENTINEL_MAX_QUEUE_DEPTH 2048

typedef struct _SENTINEL_QUEUE_ITEM {
    LIST_ENTRY            Link;
    SENTINEL_SCAN_REQUEST Request;
} SENTINEL_QUEUE_ITEM, *PSENTINEL_QUEUE_ITEM;

static PFLT_FILTER g_FilterHandle = NULL;
static PFLT_PORT   g_ServerPort   = NULL;
static PFLT_PORT   g_ClientPort   = NULL;
static ULONG       g_ClientPid    = 0;

static LIST_ENTRY  g_QueueHead;
static KSPIN_LOCK  g_QueueLock;
static LONG        g_QueueDepth = 0;
static KEVENT      g_QueueEvent;
static KEVENT      g_StopEvent;
static PKTHREAD    g_WorkerThread = NULL;
static volatile LONG g_Stopping = 0;

static VOID SentinelEnqueueEvent(_In_ const SENTINEL_SCAN_REQUEST *Req) {
    if (InterlockedCompareExchange(&g_Stopping, 0, 0) != 0) {
        return;
    }
    if (g_ClientPort == NULL) {
        return;
    }
    // 队列满则丢弃（fail-open），绝不让内核内存无限增长
    if (InterlockedIncrement(&g_QueueDepth) > SENTINEL_MAX_QUEUE_DEPTH) {
        InterlockedDecrement(&g_QueueDepth);
        return;
    }

    PSENTINEL_QUEUE_ITEM item = (PSENTINEL_QUEUE_ITEM)ExAllocatePool2(
        POOL_FLAG_NON_PAGED,
        sizeof(SENTINEL_QUEUE_ITEM),
        SENTINEL_POOL_TAG
    );
    if (item == NULL) {
        InterlockedDecrement(&g_QueueDepth);
        return;
    }

    RtlCopyMemory(&item->Request, Req, sizeof(SENTINEL_SCAN_REQUEST));

    KIRQL oldIrql;
    KeAcquireSpinLock(&g_QueueLock, &oldIrql);
    InsertTailList(&g_QueueHead, &item->Link);
    KeReleaseSpinLock(&g_QueueLock, oldIrql);

    KeSetEvent(&g_QueueEvent, IO_NO_INCREMENT, FALSE);
}

static VOID SentinelDrainRemaining(VOID) {
    for (;;) {
        PLIST_ENTRY entry = NULL;
        KIRQL oldIrql;
        KeAcquireSpinLock(&g_QueueLock, &oldIrql);
        if (!IsListEmpty(&g_QueueHead)) {
            entry = RemoveHeadList(&g_QueueHead);
        }
        KeReleaseSpinLock(&g_QueueLock, oldIrql);

        if (entry == NULL) {
            break;
        }
        InterlockedDecrement(&g_QueueDepth);
        PSENTINEL_QUEUE_ITEM item = CONTAINING_RECORD(entry, SENTINEL_QUEUE_ITEM, Link);
        ExFreePoolWithTag(item, SENTINEL_POOL_TAG);
    }
}

static VOID SentinelWorkerThread(_In_ PVOID Context) {
    UNREFERENCED_PARAMETER(Context);
    PVOID waitObjects[2] = { &g_StopEvent, &g_QueueEvent };

    for (;;) {
        NTSTATUS waitStatus = KeWaitForMultipleObjects(
            2,
            waitObjects,
            WaitAny,
            Executive,
            KernelMode,
            FALSE,
            NULL,
            NULL
        );
        if (waitStatus == STATUS_WAIT_0) {
            // StopEvent 已触发
            break;
        }

        for (;;) {
            PLIST_ENTRY entry = NULL;
            KIRQL oldIrql;
            KeAcquireSpinLock(&g_QueueLock, &oldIrql);
            if (!IsListEmpty(&g_QueueHead)) {
                entry = RemoveHeadList(&g_QueueHead);
            }
            KeReleaseSpinLock(&g_QueueLock, oldIrql);

            if (entry == NULL) {
                break;
            }
            InterlockedDecrement(&g_QueueDepth);
            PSENTINEL_QUEUE_ITEM item = CONTAINING_RECORD(entry, SENTINEL_QUEUE_ITEM, Link);

            if (g_ClientPort != NULL && InterlockedCompareExchange(&g_Stopping, 0, 0) == 0) {
                SENTINEL_SCAN_REPLY reply;
                ULONG replyLen = sizeof(reply);
                LARGE_INTEGER timeout;
                timeout.QuadPart = -200 * 10000LL; // 工作线程内 200ms 超时，完全不卡 I/O 路径
                (VOID)FltSendMessage(
                    g_FilterHandle,
                    &g_ClientPort,
                    &item->Request,
                    sizeof(item->Request),
                    &reply,
                    &replyLen,
                    &timeout
                );
            }
            ExFreePoolWithTag(item, SENTINEL_POOL_TAG);
        }
    }

    PsTerminateSystemThread(STATUS_SUCCESS);
}

static NTSTATUS SentinelInitAsyncQueue(VOID) {
    InitializeListHead(&g_QueueHead);
    KeInitializeSpinLock(&g_QueueLock);
    KeInitializeEvent(&g_QueueEvent, SynchronizationEvent, FALSE);
    KeInitializeEvent(&g_StopEvent, NotificationEvent, FALSE);
    g_Stopping = 0;
    g_QueueDepth = 0;

    HANDLE threadHandle = NULL;
    NTSTATUS status = PsCreateSystemThread(
        &threadHandle,
        THREAD_ALL_ACCESS,
        NULL,
        NULL,
        NULL,
        SentinelWorkerThread,
        NULL
    );
    if (!NT_SUCCESS(status)) {
        return status;
    }
    status = ObReferenceObjectByHandle(
        threadHandle,
        THREAD_ALL_ACCESS,
        *PsThreadType,
        KernelMode,
        (PVOID *)&g_WorkerThread,
        NULL
    );
    ZwClose(threadHandle);
    return status;
}

static VOID SentinelShutdownAsyncQueue(VOID) {
    InterlockedExchange(&g_Stopping, 1);
    KeSetEvent(&g_StopEvent, IO_NO_INCREMENT, FALSE);
    if (g_WorkerThread != NULL) {
        KeWaitForSingleObject(g_WorkerThread, Executive, KernelMode, FALSE, NULL);
        ObDereferenceObject(g_WorkerThread);
        g_WorkerThread = NULL;
    }
    SentinelDrainRemaining();
}

/*
 * ===== 扩展回调参考（默认关闭，编译前需在虚拟机验证） =====
 * 1. SENTINEL_ENABLE_PROCESS_NOTIFY: 通过 PsSetCreateProcessNotifyRoutineEx 将进程创建投递进同一个异步队列
 * 2. SENTINEL_ENABLE_REG_NOTIFY:     通过 CmRegisterCallbackEx 审计 Run/RunOnce 注册表写入
 */
#define SENTINEL_ENABLE_PROCESS_NOTIFY 0
#define SENTINEL_ENABLE_REG_NOTIFY     0

#if SENTINEL_ENABLE_PROCESS_NOTIFY
static VOID SentinelAsyncProcessNotify(
    _Inout_ PEPROCESS Process,
    _In_ HANDLE ProcessId,
    _Inout_opt_ PPS_CREATE_NOTIFY_INFO CreateInfo
) {
    UNREFERENCED_PARAMETER(Process);
    if (CreateInfo == NULL || CreateInfo->ImageFileName == NULL) {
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
    SentinelEnqueueEvent(&req);
}
#endif

#if SENTINEL_ENABLE_REG_NOTIFY
static LARGE_INTEGER g_RegCookie;
static NTSTATUS SentinelRegCallback(
    _In_ PVOID CallbackContext,
    _In_opt_ PVOID Argument1,
    _In_opt_ PVOID Argument2
) {
    UNREFERENCED_PARAMETER(CallbackContext);
    UNREFERENCED_PARAMETER(Argument2);
    // 仅审计（绝不拦截）：记录 RegNtPreSetValueKey 事件
    if ((REG_NOTIFY_CLASS)(ULONG_PTR)Argument1 == RegNtPreSetValueKey &&
        HandleToULong(PsGetCurrentProcessId()) != g_ClientPid) {
        // 生产实现中应使用 CmCallbackGetKeyObjectIDEx 读取键路径，仅过滤 \Run / \RunOnce 后投递 SentinelEnqueueEvent
    }
    return STATUS_SUCCESS;
}
#endif
