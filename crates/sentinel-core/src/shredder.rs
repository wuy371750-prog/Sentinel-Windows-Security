//! 安全强行粉碎模块（参考火绒文件粉碎思路，严格遵循系统安全边界）。
//!
//! 能力：
//! - 拒绝系统目录（SystemRoot / ProgramFiles / ProgramFiles(x86)）、盘符根目录、
//!   sentinel.exe 本身、rules 目录、符号链接与文件夹。
//! - 清除只读属性后执行多轮覆写（默认 3 轮：0x00 / 0xFF / 伪随机流）并每轮 sync_all。
//! - Windows 上遇到被占用/锁定文件且用户显式传入 `--reboot` 时，
//!   调用官方 Win32 API `MoveFileExW(path, NULL, MOVEFILE_DELAY_UNTIL_REBOOT)` 安排下次重启删除。
//!   绝不使用危险的内核句柄强拆或未签名驱动强删。
//! - `--unlock`: 经 Restart Manager 查出占用进程并结束它们（系统进程除外）。
//! - 拒绝有多个硬链接的文件：覆写会同时毁掉其他路径（可能在受保护目录）的内容。
//! - SSD / 磨损均衡提示：覆写不能绝对保证擦除 SSD 上的历史物理块。

use crate::unlock;
use crate::util::show;
use std::fs::{self, OpenOptions};
use std::io::{Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

const CHUNK_SIZE: usize = 256 * 1024;
const MAX_SHRED_BYTES: u64 = 1024 * 1024 * 1024; // 1 GB 上限，防止误操作卡死磁盘

fn norm_win_lower(p: &Path) -> String {
    p.to_string_lossy()
        .to_lowercase()
        .replace('/', "\\")
        .trim_start_matches(r"\\?\")
        .trim_end_matches('\\')
        .to_string()
}

pub fn is_protected(path: &Path) -> bool {
    let target = norm_win_lower(path);
    // 盘符根目录（如 c: 或 c:\）
    if target.len() <= 2 && target.ends_with(':') {
        return true;
    }
    if target == "/" || target.is_empty() {
        return true;
    }
    for var in ["SystemRoot", "ProgramFiles", "ProgramFiles(x86)"] {
        if let Some(root) = std::env::var_os(var) {
            let real_root = fs::canonicalize(&root).unwrap_or_else(|_| PathBuf::from(root));
            let prefix = norm_win_lower(&real_root);
            if !prefix.is_empty() && (target == prefix || target.starts_with(&(prefix + "\\"))) {
                return true;
            }
        }
    }
    if let Ok(self_exe) = std::env::current_exe() {
        if target == norm_win_lower(&self_exe) {
            return true;
        }
        if let Some(self_dir) = self_exe.parent() {
            let rules = norm_win_lower(&self_dir.join("rules")) + "\\";
            if target.starts_with(&rules) {
                return true;
            }
        }
    }
    false
}

#[cfg(unix)]
fn link_count(path: &Path) -> std::io::Result<u64> {
    use std::os::unix::fs::MetadataExt;
    Ok(fs::metadata(path)?.nlink())
}

#[cfg(windows)]
fn link_count(path: &Path) -> std::io::Result<u64> {
    use std::os::windows::fs::OpenOptionsExt;
    use std::os::windows::io::AsRawHandle;
    #[link(name = "kernel32")]
    extern "system" {
        fn GetFileInformationByHandle(file: *mut std::ffi::c_void, info: *mut [u32; 13]) -> i32;
    }
    // 只取属性（访问权限 0），即使文件被独占打开也能查询。
    let file = OpenOptions::new().access_mode(0).open(path)?;
    let mut info = [0u32; 13];
    // SAFETY: BY_HANDLE_FILE_INFORMATION 是 13 个连续的 u32。
    if unsafe { GetFileInformationByHandle(file.as_raw_handle(), &mut info) } == 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(u64::from(info[10])) // nNumberOfLinks
}

/// 结束占用文件的进程；任何一个不能结束就整体放弃。
fn release(path: &Path) -> Result<(), String> {
    let lockers = unlock::find(path)?;
    if let Some(l) = lockers.iter().find(|l| l.refuse.is_some()) {
        return Err(format!(
            "占用者 {} (PID {}) 是{}，未结束任何进程",
            l.name,
            l.pid,
            l.refuse.unwrap_or_default()
        ));
    }
    for l in &lockers {
        unlock::terminate(l).map_err(|e| format!("{} (PID {}): {e}", l.name, l.pid))?;
        println!("已结束占用进程: {} (PID {})", l.name, l.pid);
    }
    Ok(())
}

fn holders(path: &Path) -> String {
    match unlock::find(path) {
        Ok(list) if !list.is_empty() => {
            let names: Vec<String> = list
                .iter()
                .map(|l| format!("{} (PID {})", l.name, l.pid))
                .collect();
            format!(
                "\n占用者: {}。关闭它们，或加 --unlock 结束进程",
                names.join(", ")
            )
        }
        _ => String::new(),
    }
}

fn fill_pattern(buf: &mut [u8], pass: usize, state: &mut u64) {
    match pass % 3 {
        0 => buf.fill(0x00),
        1 => buf.fill(0xFF),
        _ => {
            for b in buf.iter_mut() {
                let mut x = *state;
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                *state = x;
                *b = x as u8;
            }
        }
    }
}

#[cfg(windows)]
fn schedule_delete_on_reboot(path: &Path) -> Result<(), String> {
    const MOVEFILE_DELAY_UNTIL_REBOOT: u32 = 0x4;
    #[link(name = "kernel32")]
    extern "system" {
        fn MoveFileExW(existing: *const u16, new_name: *const u16, flags: u32) -> i32;
    }
    let wide: Vec<u16> = path
        .to_string_lossy()
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    // SAFETY: wide 以 NUL 结尾且在调用期间保持存活。
    let ok = unsafe { MoveFileExW(wide.as_ptr(), std::ptr::null(), MOVEFILE_DELAY_UNTIL_REBOOT) };
    if ok != 0 {
        Ok(())
    } else {
        Err(format!(
            "安排重启删除失败（通常需要管理员权限）: {}",
            std::io::Error::last_os_error()
        ))
    }
}

#[cfg(not(windows))]
fn schedule_delete_on_reboot(_path: &Path) -> Result<(), String> {
    Err("--reboot 重启删除仅支持 Windows".into())
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ShredOutcome {
    Shredded { passes: usize, bytes: u64 },
    ScheduledOnReboot,
}

/// 粉碎单个普通文件。必须由调用方确认用户已明确传递 `--yes`。
pub fn shred_file(
    target: &Path,
    passes: usize,
    allow_reboot: bool,
    allow_unlock: bool,
) -> Result<ShredOutcome, String> {
    let passes = passes.clamp(1, 7);
    let meta =
        fs::symlink_metadata(target).map_err(|e| format!("无法访问 {}: {e}", show(target)))?;
    if !meta.is_file() {
        return Err("拒绝粉碎：仅支持普通文件，不支持文件夹或符号链接".into());
    }
    if meta.len() > MAX_SHRED_BYTES {
        return Err("拒绝粉碎：单文件超过 1 GB 安全上限".into());
    }
    let real = fs::canonicalize(target).map_err(|e| format!("无法解析路径: {e}"))?;
    if is_protected(&real) {
        return Err("拒绝粉碎：受保护的系统目录、Sentinel 程序本身或 rules 目录".into());
    }

    if link_count(&real).map_err(|e| format!("无法检查硬链接: {e}"))? > 1 {
        return Err("拒绝粉碎：该文件有多个硬链接，覆写会同时破坏其他路径".into());
    }
    if allow_unlock {
        release(&real)?;
    }

    // 尝试清除只读属性
    let mut perms = meta.permissions();
    if perms.readonly() {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            perms.set_mode(perms.mode() | 0o200);
        }
        #[cfg(windows)]
        #[allow(clippy::permissions_set_readonly_false)] // 此分支只在 Windows 编译
        perms.set_readonly(false);
        let _ = fs::set_permissions(&real, perms);
    }

    let len = meta.len();
    let open_res = OpenOptions::new().write(true).open(&real);
    let mut file = match open_res {
        Ok(f) => f,
        Err(e) => {
            if allow_reboot {
                schedule_delete_on_reboot(&real)?;
                return Ok(ShredOutcome::ScheduledOnReboot);
            }
            return Err(format!(
                "文件当前被占用或无写权限，未粉碎: {e}（若确为顽固锁定文件，可加 --reboot 安排下次重启删除）{}",
                holders(&real)
            ));
        }
    };

    let mut seed = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0xA5A5_5A5A_1234_5678)
        | 1;
    let mut buf = vec![0u8; CHUNK_SIZE];

    for pass in 0..passes {
        file.seek(SeekFrom::Start(0))
            .map_err(|e| format!("定位文件失败: {e}"))?;
        let mut remaining = len;
        while remaining > 0 {
            let chunk_len = (remaining.min(CHUNK_SIZE as u64)) as usize;
            fill_pattern(&mut buf[..chunk_len], pass, &mut seed);
            file.write_all(&buf[..chunk_len])
                .map_err(|e| format!("覆写第 {} 轮失败: {e}", pass + 1))?;
            remaining -= chunk_len as u64;
        }
        file.sync_all()
            .map_err(|e| format!("落盘第 {} 轮失败: {e}", pass + 1))?;
    }
    drop(file);

    // 截断并删除
    if let Err(e) = fs::remove_file(&real) {
        if allow_reboot {
            schedule_delete_on_reboot(&real)?;
            return Ok(ShredOutcome::ScheduledOnReboot);
        }
        return Err(format!("覆写完成但删除失败: {e}{}", holders(&real)));
    }

    Ok(ShredOutcome::Shredded { passes, bytes: len })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shreds_regular_file_and_removes_it() {
        let dir = std::env::temp_dir().join("sentinel_shred_test");
        let _ = fs::create_dir_all(&dir);
        let p = dir.join("disposable.txt");
        fs::write(&p, b"secret-test-data-1234567890").unwrap();
        let outcome = shred_file(&p, 3, false, false).unwrap();
        assert_eq!(
            outcome,
            ShredOutcome::Shredded {
                passes: 3,
                bytes: 27
            }
        );
        assert!(!p.exists());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn refuses_hard_linked_file_and_keeps_content() {
        let dir = std::env::temp_dir().join(format!("sentinel_link_{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let (a, b) = (dir.join("a"), dir.join("b"));
        fs::write(&a, b"keep").unwrap();
        fs::hard_link(&a, &b).unwrap();
        assert!(shred_file(&a, 1, false, false).is_err());
        assert_eq!(fs::read(&b).unwrap(), b"keep");
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn refuses_directory_and_root() {
        assert!(is_protected(Path::new("/")));
        let dir = std::env::temp_dir().join("sentinel_shred_dir");
        let _ = fs::create_dir_all(&dir);
        assert!(shred_file(&dir, 1, false, false).is_err());
        let _ = fs::remove_dir_all(&dir);
    }
}
