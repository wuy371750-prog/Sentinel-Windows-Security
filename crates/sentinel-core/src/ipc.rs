//! 与 Windows Minifilter 驱动 (`driver/sentinel_protocol.h`) 严格对齐的 C ABI 协议。

pub const PROTOCOL_VERSION: u32 = 1;
pub const PORT_NAME: &str = r"\SentinelFilterPort";
pub const MAX_PATH_CHARS: usize = 520;

/// 事件类型（与 C 端 SENTINEL_EVENT_* 对应）
pub const EVENT_FILE_CREATE: u32 = 1;
pub const EVENT_FILE_WRITE_CLEANUP: u32 = 2;
pub const EVENT_PROCESS_CREATE: u32 = 3;

/// 请求标志
pub const FLAG_AUDIT_ONLY: u32 = 0x1;

/// 判定结果（与 C 端 SENTINEL_VERDICT_* 对应）
pub const VERDICT_ALLOW: u32 = 0;
pub const VERDICT_LOG_ONLY: u32 = 1;
pub const VERDICT_BLOCK: u32 = 2;

#[repr(C)]
#[derive(Clone, Copy)]
pub struct ScanRequest {
    pub version: u32,
    pub event_type: u32,
    pub pid: u32,
    pub flags: u32,
    pub path_len: u32,
    pub reserved: u32,
    /// UTF-16LE，不含结尾 NUL 优先以 path_len 为准
    pub path: [u16; MAX_PATH_CHARS],
}

impl ScanRequest {
    pub fn path_string(&self) -> String {
        let n = (self.path_len as usize).min(MAX_PATH_CHARS);
        let slice = &self.path[..n];
        let end = slice.iter().position(|&c| c == 0).unwrap_or(slice.len());
        String::from_utf16_lossy(&slice[..end])
    }
}

#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct ScanReply {
    pub version: u32,
    pub verdict: u32,
    pub reason_code: u32,
    pub reserved: u32,
}

impl ScanReply {
    pub const fn allow() -> Self {
        Self {
            version: PROTOCOL_VERSION,
            verdict: VERDICT_ALLOW,
            reason_code: 0,
            reserved: 0,
        }
    }

    pub const fn log_only(reason_code: u32) -> Self {
        Self {
            version: PROTOCOL_VERSION,
            verdict: VERDICT_LOG_ONLY,
            reason_code,
            reserved: 0,
        }
    }

    pub const fn block(reason_code: u32) -> Self {
        Self {
            version: PROTOCOL_VERSION,
            verdict: VERDICT_BLOCK,
            reason_code,
            reserved: 0,
        }
    }
}

// 编译期尺寸校验：必须与 C 端 static_assert 完全一致。
const _: () = assert!(core::mem::size_of::<ScanRequest>() == 1064);
const _: () = assert!(core::mem::size_of::<ScanReply>() == 16);
