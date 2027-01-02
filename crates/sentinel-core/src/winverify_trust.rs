//! Win32 Authenticode 数字签名校验模块（纯 Rust FFI 调用 wintrust.dll，零额外依赖）。
//!
//! 用途：区分“已通过 Windows 信任链签名的系统/厂商程序”与“未签名/签名无效的可疑文件”，
//!       显著降低 PE 启发式（如高熵/加壳）在真实 Windows 上的误报。
//!
//! 集成方法：
//!   1. 复制到 `crates/sentinel-core/src/winverify_trust.rs`
//!   2. 在 `crates/sentinel-core/src/lib.rs` 中添加 `pub mod winverify_trust;`
//!   3. 在 `scanner.rs` 或 `pe_check.rs` 中对磁盘上的 PE 文件调用 `verify_file(path)`。

use std::path::Path;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SignatureStatus {
    /// 签名有效且受系统信任链认可
    Valid,
    /// 没有嵌入签名（也可能是独立 catalog 签名，此处未查 catdb）
    Unsigned,
    /// 签名已损坏、被篡改、过期或不受信任
    Invalid { error_code: u32 },
    /// 当前平台不支持或校验出错
    Unavailable(String),
}

impl SignatureStatus {
    pub fn describe(&self) -> String {
        match self {
            SignatureStatus::Valid => "Authenticode 签名有效（受系统信任）".into(),
            SignatureStatus::Unsigned => "无内嵌 Authenticode 签名".into(),
            SignatureStatus::Invalid { error_code } => {
                format!("Authenticode 签名无效或不受信任 (code=0x{error_code:08x})")
            }
            SignatureStatus::Unavailable(why) => format!("签名校验不可用: {why}"),
        }
    }
}

#[cfg(windows)]
pub fn verify_file(path: &Path) -> SignatureStatus {
    use std::ffi::c_void;
    use std::mem::{size_of, zeroed};
    use std::ptr;

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct Guid {
        data1: u32,
        data2: u16,
        data3: u16,
        data4: [u8; 8],
    }

    #[repr(C)]
    struct WinTrustFileInfo {
        cb_struct: u32,
        pcwsz_file_path: *const u16,
        h_file: *mut c_void,
        pg_known_subject: *const Guid,
    }

    #[repr(C)]
    struct WinTrustData {
        cb_struct: u32,
        p_policy_callback_data: *mut c_void,
        p_sip_client_data: *mut c_void,
        dw_ui_choice: u32,
        fdw_revocation_checks: u32,
        dw_union_choice: u32,
        p_file: *mut WinTrustFileInfo,
        dw_state_action: u32,
        h_wvt_state_data: *mut c_void,
        pwsz_url_reference: *const u16,
        dw_prov_flags: u32,
        dw_ui_context: u32,
        p_signature_settings: *mut c_void,
    }

    #[link(name = "wintrust")]
    extern "system" {
        fn WinVerifyTrust(
            hwnd: *mut c_void,
            pg_action_id: *const Guid,
            p_wvt_data: *mut WinTrustData,
        ) -> i32;
    }

    // WINTRUST_ACTION_GENERIC_VERIFY_V2: {00AAC56B-CD44-11d0-8CC2-00C04FC295EE}
    const ACTION_GENERIC_VERIFY_V2: Guid = Guid {
        data1: 0x00AA_C56B,
        data2: 0xCD44,
        data3: 0x11D0,
        data4: [0x8C, 0xC2, 0x00, 0xC0, 0x4F, 0xC2, 0x95, 0xEE],
    };

    const WTD_UI_NONE: u32 = 2;
    const WTD_REVOKE_NONE: u32 = 0; // 离线扫描不联网查 CRL，避免卡顿
    const WTD_CHOICE_FILE: u32 = 1;
    const WTD_STATEACTION_VERIFY: u32 = 1;
    const WTD_STATEACTION_CLOSE: u32 = 2;
    const WTD_CACHE_ONLY_URL_RETRIEVAL: u32 = 0x1000;

    const TRUST_E_NOSIGNATURE: u32 = 0x800B_0100;
    const TRUST_E_SUBJECT_FORM_UNKNOWN: u32 = 0x800B_0003;
    const TRUST_E_PROVIDER_UNKNOWN: u32 = 0x800B_0001;

    let wide: Vec<u16> = path
        .to_string_lossy()
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();

    unsafe {
        let mut file_info = WinTrustFileInfo {
            cb_struct: size_of::<WinTrustFileInfo>() as u32,
            pcwsz_file_path: wide.as_ptr(),
            h_file: ptr::null_mut(),
            pg_known_subject: ptr::null(),
        };

        let mut data: WinTrustData = zeroed();
        data.cb_struct = size_of::<WinTrustData>() as u32;
        data.dw_ui_choice = WTD_UI_NONE;
        data.fdw_revocation_checks = WTD_REVOKE_NONE;
        data.dw_union_choice = WTD_CHOICE_FILE;
        data.p_file = &mut file_info;
        data.dw_state_action = WTD_STATEACTION_VERIFY;
        data.dw_prov_flags = WTD_CACHE_ONLY_URL_RETRIEVAL;

        let status = WinVerifyTrust(ptr::null_mut(), &ACTION_GENERIC_VERIFY_V2, &mut data) as u32;

        // 务必 CLOSE 释放 WinVerifyTrust 内部分配的状态句柄，否则会内存泄漏
        data.dw_state_action = WTD_STATEACTION_CLOSE;
        let _ = WinVerifyTrust(ptr::null_mut(), &ACTION_GENERIC_VERIFY_V2, &mut data);

        match status {
            0 => SignatureStatus::Valid,
            TRUST_E_NOSIGNATURE | TRUST_E_SUBJECT_FORM_UNKNOWN | TRUST_E_PROVIDER_UNKNOWN => {
                SignatureStatus::Unsigned
            }
            code => SignatureStatus::Invalid { error_code: code },
        }
    }
}

#[cfg(not(windows))]
pub fn verify_file(_path: &Path) -> SignatureStatus {
    SignatureStatus::Unavailable("仅 Windows 支持 WinVerifyTrust".into())
}
