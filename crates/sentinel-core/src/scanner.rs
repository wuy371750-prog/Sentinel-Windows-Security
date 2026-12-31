//! 核心扫描引擎（重构自 Sentinel 0.2，修复了规则编码容错、可选哈希库与 ZIP 预算提示）。
use crate::amsi::{self, AmsiVerdict};
use crate::cache::{CachedVerdict, ScanCache};
use crate::defender::{self, DefenderVerdict};
use crate::immune::Memory;
use crate::util::{clean, hex, name_warnings, show};
use crate::winverify_trust::{self, SignatureStatus};
use crate::{doc_check, script_check};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::fs::{self, File};
use std::io::{Cursor, Read};
use std::path::{Path, PathBuf};
use std::time::Duration;

pub const ZIP_MAX_ENTRIES: usize = 2000;
pub const ZIP_MAX_TOTAL: u64 = 512 * 1024 * 1024;
pub const ZIP_MAX_DEPTH: u32 = 3;

#[derive(Default, Debug, Clone)]
pub struct Stats {
    pub scanned: u64,
    pub hits: u64,
    pub skipped: u64,
    pub links: u64,
    pub trusted: u64,
    pub cached: u64,
    pub errors: u64,
}

/// 加载 SHA-256 哈希库。如果 `optional` 为 true 且文件不存在，返回空表而非报错。
pub fn load_hashes(path: &Path, optional: bool) -> Result<HashMap<String, String>, String> {
    if optional && !path.exists() {
        return Ok(HashMap::new());
    }
    let text =
        fs::read_to_string(path).map_err(|e| format!("读取哈希库 {} 失败: {e}", show(path)))?;
    let mut map = HashMap::new();
    for (n, line) in text.trim_start_matches('\u{feff}').lines().enumerate() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let (hash, name) = line.split_once(',').unwrap_or((line, "未命名样本"));
        let hash = hash.trim().to_ascii_lowercase();
        if hash.len() != 64 || !hash.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(format!("哈希库第 {} 行不是 SHA-256", n + 1));
        }
        map.insert(hash, clean(name.trim()));
    }
    Ok(map)
}

/// 编译目录下所有 .yar / .yara 文件（非 UTF-8 字节用 lossy 转换，防止单个社区注释中断加载）。
pub fn load_rules(dir: &Path) -> Result<yara_x::Rules, String> {
    let mut files: Vec<PathBuf> = fs::read_dir(dir)
        .map_err(|e| format!("读取规则目录 {} 失败: {e}", show(dir)))?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| format!("枚举规则失败: {e}"))?
        .into_iter()
        .map(|e| e.path())
        .filter(|p| {
            p.extension()
                .is_some_and(|x| x.eq_ignore_ascii_case("yar") || x.eq_ignore_ascii_case("yara"))
        })
        .collect();
    if files.is_empty() {
        return Err(format!("规则目录 {} 中没有 .yar 文件", show(dir)));
    }
    files.sort();

    let mut compiler = yara_x::Compiler::new();
    compiler.enable_includes(false);
    let mut failed = 0usize;

    for file in files {
        let raw = fs::read(&file).map_err(|e| format!("读取 {} 失败: {e}", show(&file)))?;
        let text = String::from_utf8_lossy(&raw);
        let source = text.trim_start_matches('\u{feff}');
        let before = compiler.errors().len();
        let result = compiler.add_source(source).map(|_| ());
        let new_errors = compiler.errors().len() - before;
        if let Err(e) = result {
            eprintln!(
                "[警告] 规则 {} 有 {} 处编译错误，相关规则未启用。首个: {e}",
                show(&file),
                new_errors.max(1)
            );
            failed += new_errors.max(1);
        }
    }

    let rules = compiler.build();
    let loaded = rules.iter().count();
    if loaded == 0 {
        return Err("没有任何规则编译成功".into());
    }
    eprintln!(
        "已加载 {loaded} 条规则{}",
        if failed > 0 {
            format!("，{failed} 处错误")
        } else {
            String::new()
        }
    );
    Ok(rules)
}

fn read_limited(path: &Path, max: u64) -> std::io::Result<Option<Vec<u8>>> {
    let file = File::open(path)?;
    if !file.metadata()?.is_file() {
        return Err(std::io::Error::other("不是普通文件"));
    }
    let mut data = Vec::new();
    file.take(max + 1).read_to_end(&mut data)?;
    Ok((data.len() as u64 <= max).then_some(data))
}

#[derive(Debug, Clone)]
pub struct HitReport {
    pub label: String,
    pub malicious: bool,
    /// 哈希库或抗体的精确命中（唯一允许自动隔离的依据）。
    pub exact: bool,
    pub reasons: Vec<String>,
    pub sha256: String,
}

fn hash_stream(path: &Path) -> std::io::Result<String> {
    let mut hasher = Sha256::new();
    std::io::copy(&mut File::open(path)?, &mut hasher)?;
    Ok(hex(&hasher.finalize()))
}

/// ZIP 的结束记录位于文件末尾（其后最多 65535 字节注释）。要求注释长度与文件末尾吻合，
/// 避免把程序里碰巧出现的标记当成压缩包。
fn has_zip_tail(data: &[u8]) -> bool {
    let from = data.len().saturating_sub(22 + 65535);
    let tail = &data[from..];
    tail.windows(22).enumerate().any(|(i, w)| {
        w.starts_with(b"PK\x05\x06")
            && i + 22 + usize::from(u16::from_le_bytes([w[20], w[21]])) == tail.len()
    })
}

pub struct Engine<'r, 'h> {
    scanner: yara_x::Scanner<'r>,
    hashes: &'h HashMap<String, String>,
    pub max_bytes: u64,
    pub use_amsi: bool,
    pub use_defender: bool,
    pub memory: Memory,
    pub stats: Stats,
    /// 当前磁盘文件的真实路径。显示用的 label 经过净化，不能拿去打开文件。
    current: PathBuf,
    /// 可选：只记录“完整扫描且无命中”的文件。
    pub cache: Option<ScanCache>,
}

impl<'r, 'h> Engine<'r, 'h> {
    pub fn new(
        rules: &'r yara_x::Rules,
        hashes: &'h HashMap<String, String>,
        max_bytes: u64,
        timeout: Duration,
    ) -> Self {
        let mut scanner = yara_x::Scanner::new(rules);
        scanner.set_timeout(timeout);
        Self {
            scanner,
            hashes,
            max_bytes,
            use_amsi: false,
            use_defender: false,
            memory: Memory::default(),
            stats: Stats::default(),
            current: PathBuf::new(),
            cache: None,
        }
    }

    pub fn scan_file(&mut self, path: &Path, on_hit: &mut dyn FnMut(&HitReport)) {
        // 元数据在读取前取得：扫描期间文件若被改写，下次会重新扫描。
        let key = self.cache.as_ref().and_then(|c| c.make_key(path));
        if let (Some(cache), Some(key)) = (&self.cache, &key) {
            if cache.get(key) == Some(CachedVerdict::Clean) {
                self.stats.cached += 1;
                return;
            }
        }
        let before = self.problems();
        self.current = path.to_path_buf();
        match read_limited(path, self.max_bytes) {
            Ok(Some(data)) => {
                let name = path.file_name().unwrap_or_default().to_string_lossy();
                let mut budget = ZIP_MAX_TOTAL;
                self.inspect(&show(path), &name, &data, 0, &mut budget, on_hit);
            }
            Ok(None) => self.check_large(path, on_hit),
            Err(e) => {
                self.stats.errors += 1;
                println!("[错误] {}: {e}", show(path));
            }
        }
        if self.problems() == before {
            if let (Some(cache), Some(key)) = (&mut self.cache, key) {
                cache.insert(key, CachedVerdict::Clean);
            }
        }
    }

    /// 命中、跳过、错误、信任任一增加，都不能把文件记为干净。
    fn problems(&self) -> u64 {
        let s = &self.stats;
        s.hits + s.skipped + s.errors + s.trusted
    }

    /// 超过大小上限的文件不读入内存，但仍流式计算哈希并做精确比对。
    fn check_large(&mut self, path: &Path, on_hit: &mut dyn FnMut(&HitReport)) {
        let label = show(path);
        let digest = match hash_stream(path) {
            Ok(d) => d,
            Err(e) => {
                self.stats.errors += 1;
                println!("[错误] {label}: {e}");
                return;
            }
        };
        if self.memory.trusted.contains_key(&digest) {
            self.stats.trusted += 1;
            println!("[信任] {label}");
            return;
        }
        let mut reasons = Vec::new();
        if let Some(a) = self.memory.antibodies.get(&digest) {
            reasons.push(format!("抗体命中: 与你确认过的威胁“{}”完全相同", a.label));
        }
        if let Some(known) = self.hashes.get(&digest) {
            reasons.push(format!("哈希命中已知样本: {known}"));
        }
        if reasons.is_empty() {
            self.skip(&label, "超过大小上限，只比对了哈希");
        } else {
            self.stats.hits += 1;
            on_hit(&HitReport {
                label,
                malicious: true,
                exact: true,
                reasons,
                sha256: digest,
            });
        }
    }

    pub fn scan_path_tree(
        &mut self,
        root_path: &Path,
        on_hit: &mut dyn FnMut(&HitReport),
    ) -> Result<(), String> {
        let root = fs::symlink_metadata(root_path)
            .map_err(|e| format!("无法访问 {}: {e}", show(root_path)))?;
        if root.file_type().is_symlink() {
            return Err("扫描目标本身是链接，请直接指定真实路径".into());
        }

        let mut stack = vec![(root_path.to_path_buf(), root.file_type())];
        while let Some((path, kind)) = stack.pop() {
            if kind.is_symlink() {
                self.stats.links += 1;
                println!("[跳过] {}: 链接", show(&path));
            } else if kind.is_dir() {
                match fs::read_dir(&path) {
                    Ok(entries) => {
                        for entry in entries {
                            match entry.and_then(|e| Ok((e.path(), e.file_type()?))) {
                                Ok(item) => stack.push(item),
                                Err(e) => {
                                    self.stats.errors += 1;
                                    println!("[错误] {}: {e}", show(&path));
                                }
                            }
                        }
                    }
                    Err(e) => {
                        self.stats.errors += 1;
                        println!("[错误] {}: {e}", show(&path));
                    }
                }
            } else if kind.is_file() {
                self.scan_file(&path, on_hit);
            } else {
                self.skip(&show(&path), "特殊文件");
            }
        }
        Ok(())
    }

    fn inspect(
        &mut self,
        label: &str,
        name: &str,
        data: &[u8],
        depth: u32,
        zip_budget: &mut u64,
        on_hit: &mut dyn FnMut(&HitReport),
    ) {
        let digest = hex(&Sha256::digest(data));
        // 信任只按精确哈希匹配：改动一个字节就重新接受检查。
        if self.memory.trusted.contains_key(&digest) {
            self.stats.trusted += 1;
            println!("[信任] {label}");
            return;
        }
        let mut malicious = false;
        let mut exact = false;
        let mut reasons = name_warnings(name);
        let mut notes = Vec::new();
        if let Some(a) = self.memory.antibodies.get(&digest) {
            malicious = true;
            exact = true;
            reasons.push(format!("抗体命中: 与你确认过的威胁“{}”完全相同", a.label));
        } else if let Some((known, score)) = self.memory.variant_of(data) {
            reasons.push(format!(
                "疑似变种: 与“{known}”约 {:.0}% 相似",
                score * 100.0
            ));
        }
        // 仅在已知 PE 文件上追加启发式提示（高熵/RWX）；单独出现不标为恶意，避免误报正常加壳软件。
        if data.len() >= 64 && &data[0..2] == b"MZ" {
            let pe = crate::pe_check::analyze_pe(data);
            if pe.is_pe {
                notes = pe.warnings;
            }
        }
        // 脚本特征分析（含 PowerShell EncodedCommand Base64 UTF-16LE 解码检查）。
        let script = script_check::analyze_script(name, data);
        if script.is_script {
            reasons.extend(script.alerts);
            notes.extend(script.notes);
        }

        // 高危文档与快捷方式静态检查（LNK / PDF）。
        if data.starts_with(b"%PDF-") {
            let pdf = doc_check::check_pdf(data);
            reasons.extend(pdf.alerts);
            notes.extend(pdf.notes);
        } else if name.to_ascii_lowercase().ends_with(".lnk") {
            let lnk = doc_check::check_lnk(data);
            reasons.extend(lnk.alerts);
            notes.extend(lnk.notes);
        }

        // Win32 Authenticode 签名状态注解（仅对 PE 文件提示，帮助区分已签名厂商程序与未签名文件）。
        if depth == 0 && data.len() >= 64 && &data[0..2] == b"MZ" {
            let sig = winverify_trust::verify_file(&self.current);
            match sig {
                SignatureStatus::Invalid { .. } => {
                    reasons.push(sig.describe());
                }
                SignatureStatus::Unsigned => {
                    notes.push(sig.describe());
                }
                SignatureStatus::Valid | SignatureStatus::Unavailable(_) => {}
            }
        }

        if let Some(known) = self.hashes.get(&digest) {
            malicious = true;
            exact = true;
            reasons.push(format!("哈希命中已知样本: {known}"));
        }
        match self.scanner.scan(data) {
            Ok(results) => {
                for rule in results.matching_rules() {
                    let mut description = String::from("无说明");
                    for (key, value) in rule.metadata() {
                        match (key, value) {
                            ("description", yara_x::MetaValue::String(v)) => description = clean(v),
                            ("severity", yara_x::MetaValue::String("malicious")) => {
                                malicious = true
                            }
                            ("score", yara_x::MetaValue::Integer(v)) if v >= 75 => malicious = true,
                            _ => {}
                        }
                    }
                    reasons.push(format!("规则 {}: {description}", rule.identifier()));
                }
                self.stats.scanned += 1;
            }
            Err(e) => {
                self.stats.errors += 1;
                println!("[错误] {label}: 规则扫描未完成: {e}");
            }
        }
        // 可选 AMSI 只读复核（仅 Windows 支持）
        if self.use_amsi && (!reasons.is_empty() || script.is_script) {
            match amsi::scan_buffer(name, data) {
                AmsiVerdict::Detected { result_code } => {
                    malicious = true;
                    reasons.push(format!("AMSI 复核判定恶意 (code={result_code})"));
                }
                AmsiVerdict::BlockedByAdmin => {
                    reasons.push("AMSI 复核: 被管理员策略阻止".into());
                }
                AmsiVerdict::Clean => {}
                v @ (AmsiVerdict::Unavailable(_) | AmsiVerdict::Error(_)) => {
                    notes.push(v.describe());
                }
            }
        }

        // 可选 Defender 只读复核（仅对磁盘真实文件，绝不关闭或削弱 Defender）
        if self.use_defender && depth == 0 {
            let p = self.current.as_path();
            if p.is_file() {
                match defender::scan_file(p) {
                    DefenderVerdict::ThreatFound { detail } => {
                        malicious = true;
                        reasons.push(if detail.is_empty() {
                            "Defender 复核发现威胁".into()
                        } else {
                            format!("Defender 复核发现威胁: {}", clean(&detail))
                        });
                    }
                    DefenderVerdict::Clean => {}
                    v @ (DefenderVerdict::Unavailable(_) | DefenderVerdict::Error(_)) => {
                        notes.push(v.describe());
                    }
                }
            }
        }

        // PE 特征单独出现只作提示：加壳软件和安装包很常见，不计入命中。
        if reasons.is_empty() {
            for note in &notes {
                println!("[提示] {label}: {}", clean(note));
            }
        } else {
            reasons.extend(notes.iter().map(|n| clean(n)));
            self.stats.hits += 1;
            on_hit(&HitReport {
                label: label.to_string(),
                malicious,
                exact,
                reasons,
                sha256: digest,
            });
        }
        // 普通 ZIP，以及“程序 + 尾部压缩包”的自解压文件。
        if data.starts_with(b"PK\x03\x04") || (data.starts_with(b"MZ") && has_zip_tail(data)) {
            self.inspect_zip(label, data, depth + 1, zip_budget, on_hit);
        }
    }

    fn skip(&mut self, label: &str, why: &str) {
        self.stats.skipped += 1;
        println!("[跳过] {label}: {why}");
    }

    fn inspect_zip(
        &mut self,
        label: &str,
        data: &[u8],
        depth: u32,
        budget: &mut u64,
        on_hit: &mut dyn FnMut(&HitReport),
    ) {
        if depth > ZIP_MAX_DEPTH {
            return self.skip(label, "压缩包嵌套过深");
        }
        let mut archive = match zip::ZipArchive::new(Cursor::new(data)) {
            Ok(a) => a,
            Err(e) => return self.skip(label, &format!("无法解析压缩包: {e}")),
        };
        if archive.len() > ZIP_MAX_ENTRIES {
            self.skip(label, "压缩包条目过多，只检查前一部分");
        }
        for i in 0..archive.len().min(ZIP_MAX_ENTRIES) {
            if *budget == 0 {
                self.skip(label, "压缩包总解压预算已耗尽，其余条目未检查");
                break;
            }
            let mut entry = match archive.by_index(i) {
                Ok(e) => e,
                Err(e) => {
                    self.skip(
                        &format!("{label}!#{i}"),
                        &format!("无法读取（可能加密）: {e}"),
                    );
                    continue;
                }
            };
            if entry.is_dir() {
                continue;
            }
            let raw = entry.name().to_string();
            let inner = format!("{label}!{}", clean(&raw));
            let limit = self.max_bytes.min(*budget);
            let mut content = Vec::new();
            let read = (&mut entry).take(limit + 1).read_to_end(&mut content);
            *budget = budget.saturating_sub(content.len() as u64);
            match read {
                Err(e) => self.skip(&inner, &format!("解压失败: {e}")),
                Ok(_) if content.len() as u64 > limit => {
                    let why = if *budget == 0 {
                        "压缩包总解压预算耗尽"
                    } else {
                        "单条目解压后超过大小上限"
                    };
                    self.skip(&inner, why);
                }
                Ok(_) => {
                    let office = doc_check::check_office_zip_entry(&raw, &content);
                    if !office.alerts.is_empty() || !office.notes.is_empty() {
                        let mut reasons = office.alerts;
                        if reasons.is_empty() {
                            for n in &office.notes {
                                println!("[提示] {inner}: {}", clean(n));
                            }
                        } else {
                            reasons.extend(office.notes.iter().map(|n| clean(n)));
                            self.stats.hits += 1;
                            on_hit(&HitReport {
                                label: inner.clone(),
                                malicious: false,
                                exact: false,
                                reasons,
                                sha256: hex(&Sha256::digest(&content)),
                            });
                        }
                    }
                    let base = raw.rsplit(['/', '\\']).next().unwrap_or(&raw);
                    self.inspect(&inner, base, &content, depth, budget, on_hit);
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rules() -> yara_x::Rules {
        let mut c = yara_x::Compiler::new();
        c.add_source(r#"rule T { strings: $a = "UNIT-MARKER" condition: $a }"#)
            .unwrap();
        c.build()
    }

    fn run(data: &[u8], trust: bool) -> (Vec<HitReport>, Stats) {
        let (rules, hashes) = (rules(), HashMap::new());
        let mut engine = Engine::new(&rules, &hashes, 1 << 20, Duration::from_secs(5));
        if trust {
            engine
                .memory
                .trusted
                .insert(hex(&Sha256::digest(data)), "t".into());
        }
        let mut hits = Vec::new();
        let mut budget = ZIP_MAX_TOTAL;
        engine.inspect("x", "x.bin", data, 0, &mut budget, &mut |h| {
            hits.push(h.clone())
        });
        (hits, engine.stats)
    }

    #[test]
    fn trusted_content_is_not_reported() {
        let (hits, stats) = run(b"UNIT-MARKER", true);
        assert!(hits.is_empty());
        assert_eq!(stats.trusted, 1);
    }

    #[test]
    fn oversized_file_is_still_hash_checked() {
        let path = std::env::temp_dir().join(format!("sentinel-big-{}", std::process::id()));
        std::fs::write(&path, vec![b'a'; 4096]).unwrap();
        let rules = rules();
        let mut hashes = HashMap::new();
        hashes.insert(hex(&Sha256::digest(vec![b'a'; 4096])), "big".into());
        let mut engine = Engine::new(&rules, &hashes, 16, Duration::from_secs(5));
        let mut hits = Vec::new();
        engine.scan_file(&path, &mut |h| hits.push(h.clone()));
        std::fs::remove_file(&path).unwrap();
        assert_eq!(hits.len(), 1);
        assert!(hits[0].exact);
    }

    #[test]
    fn zip_appended_to_program_is_opened() {
        use std::io::Write;
        let mut writer = zip::ZipWriter::new(Cursor::new(Vec::new()));
        let options = zip::write::SimpleFileOptions::default()
            .compression_method(zip::CompressionMethod::Deflated);
        writer.start_file("inner.txt", options).unwrap();
        writer.write_all(&b"UNIT-MARKER ".repeat(50)).unwrap();
        let mut data = b"MZ-fake-stub".to_vec();
        data.extend(writer.finish().unwrap().into_inner());
        let (hits, _) = run(&data, false);
        assert!(hits.iter().any(|h| h.label == "x!inner.txt"));
    }

    #[test]
    fn rule_hit_is_not_exact() {
        let (hits, _) = run(b"UNIT-MARKER", false);
        assert_eq!(hits.len(), 1);
        assert!(!hits[0].exact);
    }
}
