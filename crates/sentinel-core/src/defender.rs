//! Microsoft Defender 只读复核模块。
//! 通过官方命令行 `MpCmdRun.exe -Scan -ScanType 3 -File <路径> -DisableRemediation` 调用。
//! 绝不关闭、削弱 Defender 或添加任何排除项。

use std::path::{Path, PathBuf};
#[cfg(windows)]
use std::process::Command;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DefenderVerdict {
    Clean,
    ThreatFound { detail: String },
    Unavailable(String),
    Error(String),
}

impl DefenderVerdict {
    pub fn describe(&self) -> String {
        match self {
            DefenderVerdict::Clean => "Defender 复核: 未发现威胁".into(),
            DefenderVerdict::ThreatFound { detail } => {
                if detail.is_empty() {
                    "Defender 复核: 发现威胁 (exit=2)".into()
                } else {
                    format!("Defender 复核: 发现威胁 ({detail})")
                }
            }
            DefenderVerdict::Unavailable(why) => format!("Defender 复核不可用: {why}"),
            DefenderVerdict::Error(why) => format!("Defender 复核失败: {why}"),
        }
    }
}

/// 查找系统中的官方 `MpCmdRun.exe`（优先使用最新的 Platform 目录）。
pub fn find_mpcmdrun() -> Option<PathBuf> {
    if let Some(pd) = std::env::var_os("ProgramData") {
        let plat = PathBuf::from(pd)
            .join("Microsoft")
            .join("Windows Defender")
            .join("Platform");
        if let Ok(entries) = std::fs::read_dir(plat) {
            let mut candidates: Vec<PathBuf> = entries
                .flatten()
                .map(|e| e.path().join("MpCmdRun.exe"))
                .filter(|p| p.is_file())
                .collect();
            candidates.sort();
            if let Some(latest) = candidates.pop() {
                return Some(latest);
            }
        }
    }
    if let Some(pf) = std::env::var_os("ProgramFiles") {
        let fallback = PathBuf::from(pf)
            .join("Windows Defender")
            .join("MpCmdRun.exe");
        if fallback.is_file() {
            return Some(fallback);
        }
    }
    None
}

/// 只读复核指定文件。使用 `-DisableRemediation` 让用户自行决定后续处理，
/// 系统原有的 Defender 实时防护完全不受影响。
pub fn scan_file(path: &Path) -> DefenderVerdict {
    #[cfg(not(windows))]
    {
        let _ = path;
        DefenderVerdict::Unavailable("仅 Windows 支持 Defender MpCmdRun.exe".into())
    }
    #[cfg(windows)]
    {
        let Some(mp) = find_mpcmdrun() else {
            return DefenderVerdict::Unavailable("未找到 MpCmdRun.exe".into());
        };
        let output = match Command::new(mp)
            .args(["-Scan", "-ScanType", "3", "-File"])
            .arg(path)
            .arg("-DisableRemediation")
            .output()
        {
            Ok(o) => o,
            Err(e) => return DefenderVerdict::Error(format!("启动 MpCmdRun.exe 失败: {e}")),
        };
        let code = output.status.code().unwrap_or(-1);
        let text = format!(
            "{}\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        let detail = text
            .lines()
            .map(str::trim)
            .filter(|l| {
                !l.is_empty() && (l.contains("found") || l.contains("Threat") || l.contains("威胁"))
            })
            .collect::<Vec<_>>()
            .join(" | ");
        match code {
            0 => DefenderVerdict::Clean,
            2 => DefenderVerdict::ThreatFound { detail },
            _ => DefenderVerdict::Error(format!("退出码 {code}: {}", detail)),
        }
    }
}
