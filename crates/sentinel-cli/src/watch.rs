//! 实时监视：轮询目录，文件写稳定后扫描。属于“落地后发现”，不能在运行前拦截。
use crate::{print_hit, Options};
use sentinel_core::immune::Memory;
use sentinel_core::quarantine;
use sentinel_core::scanner::{Engine, HitReport};
use sentinel_core::util::{clean, show};
use std::collections::HashMap;
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

type Stamp = (u64, Option<SystemTime>);

/// 列出普通文件及其大小和修改时间；不跟随链接。读不到的目录静默略过，下轮再试。
fn snapshot(roots: &[PathBuf], exclude: &Path) -> HashMap<PathBuf, Stamp> {
    let mut found = HashMap::new();
    let mut stack = roots.to_vec();
    while let Some(dir) = stack.pop() {
        let Ok(entries) = fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            let Ok(kind) = entry.file_type() else {
                continue;
            };
            if kind.is_dir() {
                if fs::canonicalize(&path).map_or(true, |p| p != exclude) {
                    stack.push(path);
                }
            } else if kind.is_file() {
                if let Ok(meta) = entry.metadata() {
                    found.insert(path, (meta.len(), meta.modified().ok()));
                }
            }
        }
    }
    found
}

/// UTC 时间（避免为日志引入时间库）。
fn timestamp() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let z = (secs / 86400) as i64 + 719_468;
    let era = z / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    let t = secs % 86400;
    format!(
        "{year}-{month:02}-{day:02} {:02}:{:02}:{:02}Z",
        t / 3600,
        t / 60 % 60,
        t % 60
    )
}

fn log(line: &str) {
    let result = quarantine::base().and_then(|base| {
        OpenOptions::new()
            .append(true)
            .create(true)
            .open(base.join("watch.log"))
            .and_then(|mut f| writeln!(f, "{} {line}", timestamp()))
            .map_err(|e| e.to_string())
    });
    if let Err(e) = result {
        eprintln!("[警告] 写日志失败: {e}");
    }
}

#[cfg(windows)]
mod os {
    use std::sync::atomic::{AtomicBool, Ordering};
    #[link(name = "user32")]
    extern "system" {
        fn MessageBoxW(window: *const u8, text: *const u16, title: *const u16, flags: u32) -> i32;
    }
    #[link(name = "kernel32")]
    extern "system" {
        fn FreeConsole() -> i32;
    }
    static OPEN: AtomicBool = AtomicBool::new(false);
    /// 同时只弹一个框，避免大量命中时刷屏；其余仍记日志。
    pub fn popup(text: String) {
        if OPEN.swap(true, Ordering::SeqCst) {
            return;
        }
        std::thread::spawn(move || {
            alert(text);
            OPEN.store(false, Ordering::SeqCst);
        });
    }
    /// 阻塞到用户关闭。
    pub fn alert(text: String) {
        let wide = |s: &str| s.encode_utf16().chain([0]).collect::<Vec<u16>>();
        let (body, title) = (wide(&text), wide("Sentinel 告警"));
        // SAFETY: 两个缓冲区均以 0 结尾，并在调用期间保持存活。
        unsafe {
            MessageBoxW(
                std::ptr::null(),
                body.as_ptr(),
                title.as_ptr(),
                0x30 | 0x10000 | 0x40000,
            )
        };
    }
    pub fn detach() {
        // SAFETY: 无参数；仅让本进程脱离控制台窗口。
        unsafe { FreeConsole() };
    }
}

#[cfg(not(windows))]
mod os {
    pub fn popup(_: String) {}
    pub fn alert(_: String) {}
    pub fn detach() {}
}

pub use os::alert;

pub fn run(engine: &mut Engine, opts: &Options) -> Result<(), String> {
    let mut roots = Vec::new();
    for target in &opts.targets {
        let meta =
            fs::symlink_metadata(target).map_err(|e| format!("无法访问 {}: {e}", show(target)))?;
        if !meta.is_dir() {
            return Err(format!("{} 不是文件夹", show(target)));
        }
        roots.push(target.clone());
    }
    let exclude = fs::canonicalize(&opts.rules).map_err(|e| format!("无法解析规则目录: {e}"))?;
    // 启动时已有的文件视为基线；要检查它们请用 scan。
    let mut done = snapshot(&roots, &exclude);
    let mut pending: HashMap<PathBuf, Stamp> = HashMap::new();
    println!(
        "开始监视 {} 个文件夹（现有 {} 个文件不重扫）。按 Ctrl+C 停止。",
        roots.len(),
        done.len()
    );
    log("监视启动");
    if opts.background {
        os::detach();
    }
    loop {
        std::thread::sleep(Duration::from_secs(2));
        let current = snapshot(&roots, &exclude);
        done.retain(|p, _| current.contains_key(p));
        pending.retain(|p, _| current.contains_key(p));
        for (path, stamp) in current {
            if done.get(&path) == Some(&stamp) {
                continue;
            }
            // 连续两轮大小和时间不变才扫描；打不开（仍在写入或被占用）就下轮再试。
            if pending.get(&path) != Some(&stamp) || File::open(&path).is_err() {
                pending.insert(path, stamp);
                continue;
            }
            pending.remove(&path);
            done.insert(path.clone(), stamp);
            check(engine, opts, &path);
        }
    }
}

fn check(engine: &mut Engine, opts: &Options, path: &Path) {
    // 重新读取记忆，让刚学到的抗体立即生效；读取失败则沿用旧的。
    match Memory::load() {
        Ok(memory) => engine.memory = memory,
        Err(e) => log(&format!("记忆读取失败: {e}")),
    }
    let mut alerts: Vec<HitReport> = Vec::new();
    let errors = engine.stats.errors;
    engine.scan_file(path, &mut |hit| {
        print_hit(hit);
        alerts.push(hit.clone());
    });
    if engine.stats.errors > errors {
        log(&format!("扫描出错: {}", show(path)));
    }
    let lines: Vec<String> = alerts
        .iter()
        .map(|h| {
            format!(
                "[{}] {}: {}",
                if h.malicious { "恶意" } else { "可疑" },
                h.label,
                h.reasons.join("；")
            )
        })
        .collect();
    let Some(first) = lines.first() else { return };
    for line in &lines {
        log(line);
    }
    // 只有精确哈希或抗体命中才自动隔离；规则和相似度可能误报，交给用户决定。
    let confirmed = alerts.iter().any(|h| h.exact);
    let action = if opts.auto && confirmed {
        match quarantine::add(path) {
            Ok(()) => "已自动隔离。可用 sentinel list / restore 处理。".to_string(),
            Err(e) => format!("自动隔离失败: {e}"),
        }
    } else {
        "尚未处理，请不要打开此文件。".to_string()
    };
    log(&format!("{action} {}", show(path)));
    if opts.popup {
        os::popup(format!("{}\n\n{}", clean(first), action));
    }
}
