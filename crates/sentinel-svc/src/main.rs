//! Sentinel 后台守护服务（审计模式优先 + 扫描缓存 + FilterPort 通信框架）。
//!
//! 启用真实内核通信步骤：
//! 1. 在 Windows 开发机取消 `Cargo.toml` 中 `windows-sys` 的注释。
//! 2. 使用 `cargo build -p sentinel-svc --release --features minifilter-port`。
//! 3. 先在快照虚拟机加载 `sentinel_drv.sys`，再以管理员运行本服务连接 `\SentinelFilterPort`。
use sentinel_core::cache::{CachedVerdict, ScanCache};
use sentinel_core::ipc::{ScanReply, ScanRequest, FLAG_AUDIT_ONLY, PORT_NAME};
use sentinel_core::scanner::{load_hashes, load_rules, Engine, HitReport};
use std::path::PathBuf;
use std::time::Duration;

/// 驱动给出的是 NT 设备路径 (\Device\HarddiskVolumeN\...)，Win32 打开时需要 GLOBALROOT 前缀。
fn win32_path(raw: &str) -> PathBuf {
    if raw.starts_with(r"\Device\") {
        PathBuf::from(format!(r"\\?\GLOBALROOT{raw}"))
    } else {
        PathBuf::from(raw)
    }
}

fn handle_request(
    engine: &mut Engine<'_, '_>,
    cache: &mut ScanCache,
    req: &ScanRequest,
) -> ScanReply {
    let path = win32_path(&req.path_string());
    let path = path.as_path();
    let audit_only = (req.flags & FLAG_AUDIT_ONLY) != 0;

    let cache_key = cache.make_key(path);
    if let Some(ref k) = cache_key {
        if let Some(cached) = cache.get(k) {
            return match (cached, audit_only) {
                (CachedVerdict::Clean, _) => ScanReply::allow(),
                (CachedVerdict::Malicious, false) => ScanReply::block(2),
                (CachedVerdict::Malicious, true) => ScanReply::log_only(2),
                (CachedVerdict::Suspicious, _) => ScanReply::log_only(1),
            };
        }
    }

    let mut hit_malicious = false;
    let mut hit_any = false;
    let incomplete_before = engine.stats.errors + engine.stats.skipped;
    engine.scan_file(path, &mut |hit: &HitReport| {
        hit_any = true;
        if hit.malicious {
            hit_malicious = true;
        }
        println!(
            "[实时事件] pid={} event={} level={} path={} reasons={:?}",
            req.pid,
            req.event_type,
            if hit.malicious { "恶意" } else { "可疑" },
            hit.label,
            hit.reasons
        );
    });

    let verdict = if !hit_any {
        CachedVerdict::Clean
    } else if hit_malicious {
        CachedVerdict::Malicious
    } else {
        CachedVerdict::Suspicious
    };

    // 出错或有内容被跳过时，“没命中”不等于干净，不能缓存。
    let incomplete = engine.stats.errors + engine.stats.skipped > incomplete_before;
    if let Some(k) = cache_key.filter(|_| !(incomplete && verdict == CachedVerdict::Clean)) {
        cache.insert(k, verdict);
    }

    match (verdict, audit_only) {
        (CachedVerdict::Clean, _) => ScanReply::allow(),
        (CachedVerdict::Malicious, false) => ScanReply::block(2),
        (CachedVerdict::Malicious, true) => ScanReply::log_only(2),
        (CachedVerdict::Suspicious, _) => ScanReply::log_only(1),
    }
}

#[cfg(all(windows, feature = "minifilter-port"))]
fn run_filter_loop(engine: &mut Engine<'_, '_>, cache: &mut ScanCache) -> Result<(), String> {
    use std::mem::{size_of, zeroed};
    use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};
    use windows_sys::Win32::Storage::InstallableFileSystems::{
        FilterConnectCommunicationPort, FilterGetMessage, FilterReplyMessage,
        FILTER_MESSAGE_HEADER, FILTER_REPLY_HEADER,
    };

    #[repr(C)]
    struct KernelMsg {
        header: FILTER_MESSAGE_HEADER,
        body: ScanRequest,
    }

    #[repr(C)]
    struct UserReply {
        header: FILTER_REPLY_HEADER,
        body: ScanReply,
    }

    let wide_port: Vec<u16> = PORT_NAME.encode_utf16().chain(std::iter::once(0)).collect();
    let mut port: HANDLE = std::ptr::null_mut();
    let hr = unsafe {
        FilterConnectCommunicationPort(
            wide_port.as_ptr(),
            0,
            std::ptr::null(),
            0,
            std::ptr::null(),
            &mut port,
        )
    };
    if hr < 0 {
        return Err(format!("连接内核端口 {PORT_NAME} 失败: HRESULT=0x{hr:08x}"));
    }
    println!("已连接到内核端口 {PORT_NAME}，开始接收文件事件（Ctrl+C 退出）。");

    loop {
        let mut msg: KernelMsg = unsafe { zeroed() };
        let hr_get = unsafe {
            FilterGetMessage(
                port,
                &mut msg.header,
                size_of::<KernelMsg>() as u32,
                std::ptr::null_mut(),
            )
        };
        if hr_get < 0 {
            eprintln!("FilterGetMessage 中断: HRESULT=0x{hr_get:08x}");
            break;
        }
        let reply_body = handle_request(engine, cache, &msg.body);
        let reply = UserReply {
            header: FILTER_REPLY_HEADER {
                Status: 0,
                MessageId: msg.header.MessageId,
            },
            body: reply_body,
        };
        let _ = unsafe { FilterReplyMessage(port, &reply.header, size_of::<UserReply>() as u32) };
    }

    unsafe { CloseHandle(port) };
    Ok(())
}

fn main() {
    let base = std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(|d| d.to_path_buf()))
        .expect("无法确定程序目录");

    let hashes = load_hashes(&base.join("hashes.txt"), true).expect("哈希库损坏");
    let rules = load_rules(&base.join("rules")).expect("加载规则失败");
    let mut engine = Engine::new(&rules, &hashes, 64 * 1024 * 1024, Duration::from_secs(5));
    let mut cache = ScanCache::new(100_000, 1);

    #[cfg(all(windows, feature = "minifilter-port"))]
    {
        if let Err(e) = run_filter_loop(&mut engine, &mut cache) {
            eprintln!("{e}");
            std::process::exit(2);
        }
        #[allow(clippy::needless_return)]
        return;
    }

    #[cfg(not(all(windows, feature = "minifilter-port")))]
    {
        let _ = (
            &mut engine,
            &mut cache,
            handle_request as fn(&mut Engine<'_, '_>, &mut ScanCache, &ScanRequest) -> ScanReply,
        );
        println!("sentinel-svc 已启动（未启用 minifilter-port feature，处于待机验证模式）。");
        println!("目标通信端口: {PORT_NAME}，缓存容量: 100,000 条。");
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn nt_device_paths_get_globalroot_prefix() {
        let p = super::win32_path(r"\Device\HarddiskVolume3\a.exe");
        assert_eq!(
            p.to_str(),
            Some(r"\\?\GLOBALROOT\Device\HarddiskVolume3\a.exe")
        );
        assert_eq!(super::win32_path(r"C:\a.exe").to_str(), Some(r"C:\a.exe"));
    }
}
