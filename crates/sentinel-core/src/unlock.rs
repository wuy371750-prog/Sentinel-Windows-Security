//! 查找并（在用户明确要求时）结束占用文件的进程，使用 Windows 官方 Restart Manager。
//! 不强拆内核句柄。系统关键进程、服务、资源管理器、Windows 目录中的程序和自身一律不结束。

#[derive(Debug, Clone)]
pub struct Locker {
    pub pid: u32,
    pub name: String,
    /// 不允许结束的原因；None 表示可以结束。
    pub refuse: Option<&'static str>,
    #[cfg_attr(not(windows), allow(dead_code))]
    started: u64,
}

#[cfg(windows)]
mod imp {
    use super::Locker;
    use crate::util::clean;
    use std::ffi::c_void;
    use std::path::Path;

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct FileTime {
        low: u32,
        high: u32,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct ProcessInfo {
        pid: u32,
        start: FileTime,
        app_name: [u16; 256],
        service_name: [u16; 64],
        app_type: i32,
        app_status: u32,
        session: u32,
        restartable: i32,
    }

    #[link(name = "rstrtmgr")]
    extern "system" {
        fn RmStartSession(session: *mut u32, flags: u32, key: *mut u16) -> u32;
        fn RmRegisterResources(
            session: u32,
            files: u32,
            names: *const *const u16,
            apps: u32,
            app_list: *const c_void,
            services: u32,
            service_list: *const c_void,
        ) -> u32;
        fn RmGetList(
            session: u32,
            needed: *mut u32,
            count: *mut u32,
            info: *mut ProcessInfo,
            reasons: *mut u32,
        ) -> u32;
        fn RmEndSession(session: u32) -> u32;
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn OpenProcess(access: u32, inherit: i32, pid: u32) -> *mut c_void;
        fn GetProcessTimes(
            process: *mut c_void,
            created: *mut FileTime,
            exited: *mut FileTime,
            kernel: *mut FileTime,
            user: *mut FileTime,
        ) -> i32;
        fn QueryFullProcessImageNameW(
            process: *mut c_void,
            flags: u32,
            name: *mut u16,
            size: *mut u32,
        ) -> i32;
        fn TerminateProcess(process: *mut c_void, code: u32) -> i32;
        fn WaitForSingleObject(handle: *mut c_void, ms: u32) -> u32;
        fn CloseHandle(handle: *mut c_void) -> i32;
    }

    const ERROR_MORE_DATA: u32 = 234;

    fn stamp(t: FileTime) -> u64 {
        (u64::from(t.high) << 32) | u64::from(t.low)
    }

    pub fn find(path: &Path) -> Result<Vec<Locker>, String> {
        let text = path.to_string_lossy();
        // Restart Manager 不认 \\?\ 前缀。
        let text = text.strip_prefix(r"\\?\").unwrap_or(&text);
        let wide: Vec<u16> = text.encode_utf16().chain([0]).collect();
        let mut session = 0u32;
        let mut key = [0u16; 33];
        // SAFETY: 缓冲区大小符合 CCH_RM_SESSION_KEY + 1。
        let rc = unsafe { RmStartSession(&mut session, 0, key.as_mut_ptr()) };
        if rc != 0 {
            return Err(format!("Restart Manager 启动失败 (错误 {rc})"));
        }
        let result = (|| {
            let names = [wide.as_ptr()];
            // SAFETY: names 与 wide 在调用期间存活。
            let rc = unsafe {
                RmRegisterResources(
                    session,
                    1,
                    names.as_ptr(),
                    0,
                    std::ptr::null(),
                    0,
                    std::ptr::null(),
                )
            };
            if rc != 0 {
                return Err(format!("登记文件失败 (错误 {rc})"));
            }
            let mut list: Vec<ProcessInfo> = Vec::new();
            for _ in 0..4 {
                let (mut needed, mut count, mut reasons) = (0u32, list.len() as u32, 0u32);
                // SAFETY: list 至少有 count 个元素。
                let rc = unsafe {
                    RmGetList(
                        session,
                        &mut needed,
                        &mut count,
                        list.as_mut_ptr(),
                        &mut reasons,
                    )
                };
                if rc == 0 {
                    list.truncate(count as usize);
                    return Ok(list.iter().map(describe).collect());
                }
                if rc != ERROR_MORE_DATA {
                    return Err(format!("查询占用进程失败 (错误 {rc})"));
                }
                // SAFETY: ProcessInfo 全零是合法值。
                list = vec![unsafe { std::mem::zeroed() }; needed as usize];
            }
            Err("占用进程列表持续变化".into())
        })();
        // SAFETY: session 由 RmStartSession 返回。
        unsafe { RmEndSession(session) };
        result
    }

    fn describe(p: &ProcessInfo) -> Locker {
        let end = p.app_name.iter().position(|&c| c == 0).unwrap_or(256);
        let refuse = match p.app_type {
            3 => Some("系统服务"),
            4 => Some("资源管理器"),
            1000 => Some("系统关键进程"),
            _ if p.pid <= 4 || p.pid == std::process::id() => Some("系统或自身进程"),
            _ => None,
        };
        Locker {
            pid: p.pid,
            name: clean(&String::from_utf16_lossy(&p.app_name[..end])),
            refuse,
            started: stamp(p.start),
        }
    }

    pub fn terminate(locker: &Locker) -> Result<(), String> {
        if let Some(why) = locker.refuse {
            return Err(format!("拒绝结束{why}"));
        }
        // PROCESS_TERMINATE | PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE
        // SAFETY: 仅按值传参；返回句柄在下方关闭。
        let handle = unsafe { OpenProcess(0x0001 | 0x1000 | 0x0010_0000, 0, locker.pid) };
        if handle.is_null() {
            return Err(format!("无法打开进程: {}", std::io::Error::last_os_error()));
        }
        let result = (|| {
            let zero = FileTime { low: 0, high: 0 };
            let (mut created, mut a, mut b, mut c) = (zero, zero, zero, zero);
            // SAFETY: handle 有效，四个输出指针均指向本地变量。
            let ok = unsafe { GetProcessTimes(handle, &mut created, &mut a, &mut b, &mut c) };
            if ok == 0 || stamp(created) != locker.started {
                return Err("进程已更换，未结束".into());
            }
            let mut name = vec![0u16; 32768];
            let mut size = name.len() as u32;
            // SAFETY: size 为缓冲区长度。
            if unsafe { QueryFullProcessImageNameW(handle, 0, name.as_mut_ptr(), &mut size) } == 0 {
                return Err("无法确认进程路径，未结束".into());
            }
            let image = String::from_utf16_lossy(&name[..size as usize]).to_lowercase();
            let windows = std::env::var("SystemRoot")
                .unwrap_or_else(|_| r"C:\Windows".into())
                .to_lowercase();
            if image.starts_with(&format!("{windows}\\")) {
                return Err("拒绝结束 Windows 目录中的程序".into());
            }
            // SAFETY: handle 带 PROCESS_TERMINATE 权限。
            if unsafe { TerminateProcess(handle, 1) } == 0 {
                return Err(format!("结束失败: {}", std::io::Error::last_os_error()));
            }
            // SAFETY: handle 带 SYNCHRONIZE 权限。
            if unsafe { WaitForSingleObject(handle, 5000) } != 0 {
                return Err("进程未在 5 秒内退出".into());
            }
            Ok(())
        })();
        // SAFETY: handle 非空且只关闭一次。
        unsafe { CloseHandle(handle) };
        result
    }
}

#[cfg(not(windows))]
mod imp {
    use super::Locker;
    use std::path::Path;

    pub fn find(_: &Path) -> Result<Vec<Locker>, String> {
        Ok(Vec::new())
    }

    pub fn terminate(_: &Locker) -> Result<(), String> {
        Err("仅支持 Windows".into())
    }
}

pub use imp::{find, terminate};
