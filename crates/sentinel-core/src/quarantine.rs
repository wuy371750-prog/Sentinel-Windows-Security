//! 隔离区：流式分块读写（避免 512MB 大文件产生 ~2GB 内存峰值），支持按编号还原。
use crate::immune;
use crate::util::{clean, hex, show};
use sha2::{Digest, Sha256};
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

const MAX_BYTES: u64 = 512 * 1024 * 1024;
const CHUNK_SIZE: usize = 256 * 1024;
const KEY: u8 = 0xA5;

pub fn base() -> Result<PathBuf, String> {
    let base = std::env::var_os("LOCALAPPDATA")
        .map(|v| PathBuf::from(v).join("Sentinel"))
        .or_else(|| std::env::var_os("HOME").map(|v| PathBuf::from(v).join(".sentinel")))
        .filter(|p| p.is_absolute())
        .ok_or("无法确定隔离区位置")?;
    fs::create_dir_all(&base).map_err(|e| format!("无法创建数据目录: {e}"))?;
    Ok(base)
}

pub fn store() -> Result<PathBuf, String> {
    let dir = base()?.join("quarantine");
    fs::create_dir_all(&dir).map_err(|e| format!("无法创建隔离区: {e}"))?;
    Ok(dir)
}

/// 显示时去掉 Windows 长路径前缀；记录文件里仍保存完整形式。
fn pretty(path: &str) -> String {
    clean(path.strip_prefix(r"\\?\").unwrap_or(path))
}

fn norm_win_lower(p: &Path) -> String {
    p.to_string_lossy()
        .to_lowercase()
        .replace('/', "\\")
        .trim_start_matches(r"\\?\")
        .trim_end_matches('\\')
        .to_string()
}

/// 拒绝隔离/还原进关键系统目录或 Sentinel 自身目录。
fn is_protected(path: &Path) -> bool {
    let target = norm_win_lower(path);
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
        // 只保护程序本身和规则目录；保护整个所在文件夹会让“放在下载目录里运行”时什么都隔离不了。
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

/// 流式复制 + 异或变换 + 计算明文 SHA-256。
fn copy_xor_hash(src: &Path, dst: &Path, max_bytes: u64) -> Result<(String, u64), String> {
    let mut reader = File::open(src).map_err(|e| format!("打开 {} 失败: {e}", show(src)))?;
    let mut writer = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(dst)
        .map_err(|e| format!("创建 {} 失败: {e}", show(dst)))?;

    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; CHUNK_SIZE];
    let mut total = 0u64;

    let res: Result<(), String> = (|| {
        loop {
            let n = reader
                .read(&mut buf)
                .map_err(|e| format!("读取失败: {e}"))?;
            if n == 0 {
                break;
            }
            total = total.checked_add(n as u64).ok_or("文件大小溢出")?;
            if total > max_bytes {
                return Err("文件超过 512 MB".into());
            }
            hasher.update(&buf[..n]);
            for b in &mut buf[..n] {
                *b ^= KEY;
            }
            writer
                .write_all(&buf[..n])
                .map_err(|e| format!("写入失败: {e}"))?;
        }
        writer.sync_all().map_err(|e| format!("落盘失败: {e}"))?;
        Ok(())
    })();

    if let Err(e) = res {
        drop(writer);
        let _ = fs::remove_file(dst);
        return Err(e);
    }
    Ok((hex(&hasher.finalize()), total))
}

fn hash_file_stream(path: &Path, xor_decode: bool) -> Result<String, String> {
    let mut reader = File::open(path).map_err(|e| format!("打开 {} 失败: {e}", show(path)))?;
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; CHUNK_SIZE];
    loop {
        let n = reader
            .read(&mut buf)
            .map_err(|e| format!("读取失败: {e}"))?;
        if n == 0 {
            break;
        }
        if xor_decode {
            for b in &mut buf[..n] {
                *b ^= KEY;
            }
        }
        hasher.update(&buf[..n]);
    }
    Ok(hex(&hasher.finalize()))
}

pub fn add(target: &Path) -> Result<(), String> {
    let meta =
        fs::symlink_metadata(target).map_err(|e| format!("无法访问 {}: {e}", show(target)))?;
    if !meta.is_file() {
        return Err("只能处理普通文件，不处理文件夹或链接".into());
    }
    if meta.len() > MAX_BYTES {
        return Err("文件超过 512 MB".into());
    }
    let real = fs::canonicalize(target).map_err(|e| format!("无法解析路径: {e}"))?;
    if is_protected(&real) {
        return Err("拒绝隔离受保护的系统目录或 Sentinel 目录中的文件".into());
    }
    let original = real
        .to_str()
        .filter(|p| !p.contains(['\r', '\n']))
        .ok_or("路径含无法记录的字符")?;

    let dir = store()?;
    let time = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let tmp_id = format!("tmp{:016x}", time as u64);
    let tmp_blob = dir.join(format!("{tmp_id}.bin"));

    let (digest, _) = copy_xor_hash(&real, &tmp_blob, MAX_BYTES)
        .map_err(|e| format!("写入隔离区失败，原文件未动: {e}"))?;

    let id = format!("{}{:08x}", &digest[..8], time as u32);
    let blob = dir.join(format!("{id}.bin"));
    let info = dir.join(format!("{id}.meta"));

    if let Err(e) = fs::rename(&tmp_blob, &blob) {
        let _ = fs::remove_file(&tmp_blob);
        return Err(format!("提交隔离文件失败，原文件未动: {e}"));
    }

    let mut meta_file = match OpenOptions::new().write(true).create_new(true).open(&info) {
        Ok(f) => f,
        Err(e) => {
            let _ = fs::remove_file(&blob);
            return Err(format!("写入记录失败，原文件未动: {e}"));
        }
    };
    if let Err(e) = meta_file
        .write_all(format!("{digest}\n{original}\n").as_bytes())
        .and_then(|()| meta_file.sync_all())
    {
        let _ = fs::remove_file(&blob);
        let _ = fs::remove_file(&info);
        return Err(format!("写入记录失败，原文件未动: {e}"));
    }

    let verified = hash_file_stream(&blob, true).ok().as_deref() == Some(digest.as_str());
    let unchanged = hash_file_stream(&real, false).ok().as_deref() == Some(digest.as_str());
    let removed = if verified && unchanged {
        fs::remove_file(&real)
    } else {
        Err(std::io::Error::other(
            "校验未通过或原文件在隔离期间发生变化",
        ))
    };
    if let Err(e) = removed {
        let _ = fs::remove_file(&blob);
        let _ = fs::remove_file(&info);
        return Err(format!(
            "未能移除原文件，已撤销隔离（文件可能正在运行）: {e}"
        ));
    }
    println!("已隔离: {}\n编号: {id}", pretty(original));
    // 隔离已成功；学习失败只提示，不回滚。
    let name = real.file_name().unwrap_or_default().to_string_lossy();
    if let Err(e) = learn_from_blob(&blob, &digest, &name) {
        eprintln!("[警告] 已隔离，但未能生成抗体: {e}");
    }
    Ok(())
}

const FINGERPRINT_LIMIT: u64 = 64 * 1024 * 1024;

fn learn_from_blob(blob: &Path, digest: &str, name: &str) -> Result<(), String> {
    let small = fs::metadata(blob).map_err(|e| e.to_string())?.len() <= FINGERPRINT_LIMIT;
    let data = if small {
        let mut data = fs::read(blob).map_err(|e| e.to_string())?;
        data.iter_mut().for_each(|b| *b ^= KEY);
        Some(data)
    } else {
        None
    };
    immune::learn_hash(digest.to_string(), data.as_deref(), name)
}

fn read_info(path: &Path) -> Option<(String, String)> {
    let text = fs::read_to_string(path).ok()?;
    let mut lines = text.lines();
    Some((lines.next()?.to_string(), lines.next()?.to_string()))
}

pub fn list() -> Result<(), String> {
    let mut items = Vec::new();
    for entry in fs::read_dir(store()?).map_err(|e| e.to_string())? {
        let path = entry.map_err(|e| e.to_string())?.path();
        if path.extension().is_some_and(|x| x == "meta") {
            let id = path
                .file_stem()
                .unwrap_or_default()
                .to_string_lossy()
                .to_string();
            let desc = match read_info(&path) {
                Some((_, original)) => pretty(&original),
                None => "（记录损坏）".to_string(),
            };
            items.push((id, desc));
        }
    }
    items.sort_by(|a, b| a.0.cmp(&b.0));
    for (id, desc) in &items {
        println!("{}  {}", clean(id), desc);
    }
    println!("共 {} 项", items.len());
    Ok(())
}

pub fn restore(id: &str) -> Result<(), String> {
    if id.len() != 16 || !id.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("编号应为 16 位十六进制，用 list 查看".into());
    }
    let dir = store()?;
    let (blob, info) = (
        dir.join(format!("{id}.bin")),
        dir.join(format!("{id}.meta")),
    );
    let (digest, original) = read_info(&info).ok_or("找不到该编号或记录损坏")?;
    let target = PathBuf::from(&original);
    if !target.is_absolute() || is_protected(&target) {
        return Err("记录中的目标路径不允许还原".into());
    }
    if hash_file_stream(&blob, true)? != digest {
        return Err("隔离副本校验失败，未还原".into());
    }
    copy_xor_hash(&blob, &target, MAX_BYTES)
        .map_err(|e| format!("还原失败（不会覆盖已有文件，原文件夹须存在）: {e}"))?;
    // 核对实际写出的内容；不符则删掉刚写的文件，保留隔离副本。
    if hash_file_stream(&target, false)? != digest {
        let _ = fs::remove_file(&target);
        return Err("还原出的内容校验失败".into());
    }
    let _ = fs::remove_file(&blob);
    let _ = fs::remove_file(&info);
    println!("已还原: {}", pretty(&original));
    match immune::forget(&digest, None) {
        Ok(true) => println!("已撤销对应抗体。若确认是误报，可运行 sentinel trust <文件>"),
        Ok(false) => {}
        Err(e) => eprintln!("[警告] 未能撤销抗体: {e}"),
    }
    Ok(())
}
