//! Windows AMSI 联动复核模块（纯 Rust 动态加载 amsi.dll，无需 C# 或额外运行时）。
//! 只做只读复核，不修改、不关闭任何系统防护。

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AmsiVerdict {
    Clean,
    BlockedByAdmin,
    Detected { result_code: u32 },
    Unavailable(String),
    Error(String),
}

impl AmsiVerdict {
    pub fn describe(&self) -> String {
        match self {
            AmsiVerdict::Clean => "AMSI 复核: 未发现威胁".into(),
            AmsiVerdict::BlockedByAdmin => "AMSI 复核: 被管理员策略阻止".into(),
            AmsiVerdict::Detected { result_code } => {
                format!("AMSI 复核: 判定为恶意 (AMSI_RESULT={result_code})")
            }
            AmsiVerdict::Unavailable(why) => format!("AMSI 复核不可用: {why}"),
            AmsiVerdict::Error(why) => format!("AMSI 复核失败: {why}"),
        }
    }
}

/// 扫描内存缓冲区。非 Windows 平台返回 Unavailable。
#[cfg(windows)]
pub fn scan_buffer(name: &str, data: &[u8]) -> AmsiVerdict {
    use std::ffi::c_void;
    use std::ptr;

    type HModule = *mut c_void;
    type HContext = *mut c_void;
    type HSession = *mut c_void;
    type HResult = i32;

    const AMSI_RESULT_BLOCKED_BY_ADMIN_START: u32 = 0x4000;
    const AMSI_RESULT_BLOCKED_BY_ADMIN_END: u32 = 0x4FFF;
    const AMSI_RESULT_DETECTED: u32 = 32768;

    #[link(name = "kernel32")]
    extern "system" {
        fn LoadLibraryW(name: *const u16) -> HModule;
        fn FreeLibrary(module: HModule) -> i32;
        fn GetProcAddress(module: HModule, proc_name: *const u8) -> *mut c_void;
    }

    type FnInit = unsafe extern "system" fn(*const u16, *mut HContext) -> HResult;
    type FnUninit = unsafe extern "system" fn(HContext);
    type FnOpenSession = unsafe extern "system" fn(HContext, *mut HSession) -> HResult;
    type FnCloseSession = unsafe extern "system" fn(HContext, HSession);
    type FnScanBuffer = unsafe extern "system" fn(
        HContext,
        *const c_void,
        u32,
        *const u16,
        HSession,
        *mut u32,
    ) -> HResult;

    if data.is_empty() {
        return AmsiVerdict::Clean;
    }
    if data.len() > u32::MAX as usize {
        return AmsiVerdict::Unavailable("缓冲区超过 AMSI 单次大小上限".into());
    }

    let wide = |s: &str| {
        s.encode_utf16()
            .chain(std::iter::once(0))
            .collect::<Vec<u16>>()
    };
    let dll = wide("amsi.dll");
    let app = wide("SentinelScanner");
    let content_name = wide(name);

    unsafe {
        let module = LoadLibraryW(dll.as_ptr());
        if module.is_null() {
            return AmsiVerdict::Unavailable("未能加载 amsi.dll".into());
        }
        let load = |sym: &[u8]| GetProcAddress(module, sym.as_ptr());
        let p_init = load(b"AmsiInitialize\0");
        let p_uninit = load(b"AmsiUninitialize\0");
        let p_open = load(b"AmsiOpenSession\0");
        let p_close = load(b"AmsiCloseSession\0");
        let p_scan = load(b"AmsiScanBuffer\0");
        if p_init.is_null()
            || p_uninit.is_null()
            || p_open.is_null()
            || p_close.is_null()
            || p_scan.is_null()
        {
            FreeLibrary(module);
            return AmsiVerdict::Unavailable("amsi.dll 缺少导出函数".into());
        }

        let amsi_init: FnInit = std::mem::transmute(p_init);
        let amsi_uninit: FnUninit = std::mem::transmute(p_uninit);
        let amsi_open: FnOpenSession = std::mem::transmute(p_open);
        let amsi_close: FnCloseSession = std::mem::transmute(p_close);
        let amsi_scan: FnScanBuffer = std::mem::transmute(p_scan);

        let mut ctx: HContext = ptr::null_mut();
        let hr = amsi_init(app.as_ptr(), &mut ctx);
        if hr < 0 || ctx.is_null() {
            FreeLibrary(module);
            return AmsiVerdict::Error(format!("AmsiInitialize 失败: 0x{hr:08x}"));
        }

        let mut session: HSession = ptr::null_mut();
        let hr_open = amsi_open(ctx, &mut session);
        if hr_open < 0 {
            amsi_uninit(ctx);
            FreeLibrary(module);
            return AmsiVerdict::Error(format!("AmsiOpenSession 失败: 0x{hr_open:08x}"));
        }

        let mut result: u32 = 0;
        let hr_scan = amsi_scan(
            ctx,
            data.as_ptr() as *const c_void,
            data.len() as u32,
            content_name.as_ptr(),
            session,
            &mut result,
        );

        amsi_close(ctx, session);
        amsi_uninit(ctx);
        FreeLibrary(module);

        if hr_scan < 0 {
            return AmsiVerdict::Error(format!("AmsiScanBuffer 失败: 0x{hr_scan:08x}"));
        }
        if result >= AMSI_RESULT_DETECTED {
            AmsiVerdict::Detected {
                result_code: result,
            }
        } else if (AMSI_RESULT_BLOCKED_BY_ADMIN_START..=AMSI_RESULT_BLOCKED_BY_ADMIN_END)
            .contains(&result)
        {
            AmsiVerdict::BlockedByAdmin
        } else {
            AmsiVerdict::Clean
        }
    }
}

#[cfg(not(windows))]
pub fn scan_buffer(_name: &str, _data: &[u8]) -> AmsiVerdict {
    AmsiVerdict::Unavailable("仅 Windows 支持 AMSI".into())
}
