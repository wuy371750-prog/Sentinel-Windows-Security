//! 通用工具：输出净化、十六进制编码、文件名风险提示。
use std::path::Path;

/// 去掉控制字符和双向排版字符，防止恶意文件名伪造终端输出或倒序显示扩展名。
pub fn clean(text: &str) -> String {
    text.chars()
        .map(|c| match c {
            c if c.is_control() => '?',
            '\u{200B}'..='\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}' => '?',
            c => c,
        })
        .collect()
}

pub fn show(path: &Path) -> String {
    clean(&path.to_string_lossy())
}

pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// 仅凭文件名的可疑特征。
pub fn name_warnings(name: &str) -> Vec<String> {
    let mut out = Vec::new();
    if name
        .chars()
        .any(|c| matches!(c, '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}'))
    {
        out.push("文件名含双向排版字符，可能用于伪装扩展名".into());
    }
    let lower = name.trim_end().to_lowercase();
    let mut parts = lower.rsplit('.');
    let (last, previous) = (parts.next(), parts.next());
    let has_more = parts.next().is_some();
    let runnable = matches!(
        last,
        Some("exe" | "scr" | "com" | "bat" | "cmd" | "vbs" | "js" | "ps1" | "lnk" | "pif")
    );
    let document = matches!(
        previous.map(str::trim),
        Some("pdf" | "doc" | "docx" | "xls" | "xlsx" | "jpg" | "jpeg" | "png" | "txt" | "mp4")
    );
    if runnable && document && has_more {
        out.push("双扩展名：看起来像文档，实际是可执行文件或脚本".into());
    }
    out
}
