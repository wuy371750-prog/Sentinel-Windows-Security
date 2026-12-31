//! 合规自我保护：完整性基线与防篡改校验。
//!
//! 原则：
//! - 通过 SHA-256 基线清单检测 sentinel.exe、hashes.txt、rules/*.yar 是否被恶意软件篡改或删除。
//! - 不隐藏进程、不挂钩系统、不阻止合法管理员卸载或停用。
//! - 若需崩溃/被杀后自动拉起，请使用官方计划任务脚本 `Install-Watchdog.ps1`。

use crate::quarantine;
use crate::util::{clean, hex, show};
use sha2::{Digest, Sha256};
use std::fs::{self, File};
use std::io::Read;
use std::path::{Path, PathBuf};

const MANIFEST_NAME: &str = "integrity.manifest";

#[derive(Debug, Default)]
pub struct CheckResult {
    pub checked: usize,
    pub modified: Vec<String>,
    pub missing: Vec<String>,
    /// 建立基线后 rules 目录里多出来的规则文件。
    pub added: Vec<String>,
}

impl CheckResult {
    pub fn is_clean(&self) -> bool {
        self.checked > 0
            && self.modified.is_empty()
            && self.missing.is_empty()
            && self.added.is_empty()
    }
}

fn manifest_path() -> Result<PathBuf, String> {
    Ok(quarantine::base()?.join(MANIFEST_NAME))
}

fn hash_file(path: &Path) -> Result<String, String> {
    let mut f = File::open(path).map_err(|e| format!("读取 {} 失败: {e}", show(path)))?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = f.read(&mut buf).map_err(|e| format!("读取失败: {e}"))?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hex(&hasher.finalize()))
}

fn collect_targets(exe_path: &Path) -> Vec<PathBuf> {
    let mut targets = Vec::new();
    if exe_path.is_file() {
        targets.push(exe_path.to_path_buf());
    }
    if let Some(base_dir) = exe_path.parent() {
        let hashes = base_dir.join("hashes.txt");
        if hashes.is_file() {
            targets.push(hashes);
        }
        let rules_dir = base_dir.join("rules");
        if let Ok(entries) = fs::read_dir(&rules_dir) {
            let mut rules: Vec<PathBuf> = entries
                .flatten()
                .map(|e| e.path())
                .filter(|p| {
                    p.is_file()
                        && p.extension().is_some_and(|x| {
                            x.eq_ignore_ascii_case("yar") || x.eq_ignore_ascii_case("yara")
                        })
                })
                .collect();
            rules.sort();
            targets.extend(rules);
        }
    }
    targets
}

/// 生成或刷新当前程序的完整性基线。
pub fn init_baseline(exe_path: &Path) -> Result<usize, String> {
    let targets = collect_targets(exe_path);
    if targets.is_empty() {
        return Err("未找到可纳入完整性基线的文件".into());
    }
    let mut lines = Vec::with_capacity(targets.len());
    for p in &targets {
        let real = fs::canonicalize(p).unwrap_or_else(|_| p.clone());
        let digest = hash_file(&real)?;
        let raw = real.to_string_lossy().replace(['\t', '\r', '\n'], "");
        lines.push(format!("{digest}\t{raw}"));
    }
    let target = manifest_path()?;
    let tmp = target.with_extension("tmp");
    fs::write(&tmp, lines.join("\n") + "\n")
        .and_then(|()| fs::rename(&tmp, &target))
        .map_err(|e| format!("写入完整性基线失败: {e}"))?;
    Ok(lines.len())
}

/// 校验完整性基线。
pub fn verify_baseline() -> Result<CheckResult, String> {
    let path = manifest_path()?;
    let text = fs::read_to_string(&path).map_err(|e| {
        if e.kind() == std::io::ErrorKind::NotFound {
            "尚未建立完整性基线，请先运行: sentinel protect-init".into()
        } else {
            format!("读取完整性基线失败: {e}")
        }
    })?;
    let mut res = CheckResult::default();
    for line in text.lines().filter(|l| !l.trim().is_empty()) {
        let Some((expected, raw_path)) = line.split_once('\t') else {
            return Err("integrity.manifest 格式损坏".into());
        };
        if expected.len() != 64 || !expected.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err("integrity.manifest 哈希格式损坏".into());
        }
        let p = Path::new(raw_path);
        res.checked += 1;
        if !p.exists() {
            res.missing.push(clean(raw_path));
            continue;
        }
        match hash_file(p) {
            Ok(actual) if actual == expected => {}
            Ok(_) => res.modified.push(clean(raw_path)),
            Err(_) => res.missing.push(clean(raw_path)),
        }
    }
    let known: Vec<PathBuf> = text
        .lines()
        .filter_map(|l| l.split_once('\t'))
        .map(|(_, p)| PathBuf::from(p))
        .collect();
    let mut dirs: Vec<&Path> = known
        .iter()
        .filter_map(|p| p.parent())
        .filter(|d| d.file_name().is_some_and(|n| n == "rules"))
        .collect();
    dirs.dedup();
    for dir in dirs {
        for entry in fs::read_dir(dir).into_iter().flatten().flatten() {
            let p = entry.path();
            let is_rule = p
                .extension()
                .is_some_and(|x| x.eq_ignore_ascii_case("yar") || x.eq_ignore_ascii_case("yara"));
            if is_rule && !known.contains(&p) {
                res.added.push(show(&p));
            }
        }
    }
    Ok(res)
}
