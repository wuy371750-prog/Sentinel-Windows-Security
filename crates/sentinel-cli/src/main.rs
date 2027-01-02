//! Sentinel CLI。
mod watch;

use sentinel_core::cache::ScanCache;
use sentinel_core::immune::{self, Memory};
use sentinel_core::integrity;
use sentinel_core::posture;
use sentinel_core::quarantine;
use sentinel_core::report;
use sentinel_core::scanner::{load_hashes, load_rules, Engine, HitReport};
use sentinel_core::shredder::{self, ShredOutcome};
use sentinel_core::util::{clean, show};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Duration;

const USAGE: &str = "用法:\n\
  sentinel scan <文件或文件夹>... [--rules 目录] [--hashes 文件] [--max-mb N] [--cache] [--amsi] [--defender] [--json 文件] [--html 文件]\n\
  sentinel check <文件> [--rules 目录] [--hashes 文件]   全量复核（哈希+YARA+PE+签名+脚本+AMSI+Defender）\n\
  sentinel watch <文件夹>... [--popup] [--auto] [--background]  落地后监视（不能执行前拦截）\n\
  sentinel posture                查看六边形防御态势（只读）\n\
  sentinel protect-init           建立核心文件 SHA-256 完整性基线\n\
  sentinel protect-check [--popup]  校验核心文件是否被篡改或缺失\n\
  sentinel shred <文件> [--passes 1..7] [--unlock] [--reboot] --yes  强行粉碎普通文件\n\
  sentinel quarantine <文件>      隔离一个文件\n\
  sentinel list                   查看隔离区\n\
  sentinel restore <编号>         还原到原位置并撤销抗体\n\
  sentinel learn <文件>           确认是威胁，只记忆不移动\n\
  sentinel trust <文件>           确认是误报，以后不再报告\n\
  sentinel forget <SHA-256>       删除一条抗体或信任\n\
  sentinel immunity               查看免疫记忆\n\
退出码: 0 成功/未发现  1 有命中/完整性异常  2 出错或扫描不完整";

struct Options {
    watch: bool,
    popup: bool,
    auto: bool,
    background: bool,
    targets: Vec<PathBuf>,
    rules: PathBuf,
    hashes: PathBuf,
    hashes_explicit: bool,
    max_bytes: u64,
    cache: bool,
    use_amsi: bool,
    use_defender: bool,
    json_out: Option<PathBuf>,
    html_out: Option<PathBuf>,
}

fn parse_args() -> Result<Options, String> {
    let mut args = std::env::args_os().skip(1);
    let (watch, check_mode) = match args.next().as_ref().and_then(|a| a.to_str()) {
        Some("scan") => (false, false),
        Some("check") => (false, true),
        Some("watch") => (true, false),
        _ => return Err(USAGE.into()),
    };
    let (mut popup, mut auto, mut background) = (false, false, false);
    let base = std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(Path::to_path_buf))
        .ok_or("无法确定程序所在目录")?;
    let mut targets = Vec::new();
    let mut rules = base.join("rules");
    let mut hashes = base.join("hashes.txt");
    let mut hashes_explicit = false;
    let mut max_mb: u64 = 64;
    let mut cache = false;
    let mut use_amsi = check_mode;
    let mut use_defender = check_mode;
    let mut json_out = None;
    let mut html_out = None;
    while let Some(arg) = args.next() {
        match arg.to_str() {
            Some("--rules") => rules = args.next().ok_or("--rules 缺少值")?.into(),
            Some("--hashes") => {
                hashes = args.next().ok_or("--hashes 缺少值")?.into();
                hashes_explicit = true;
            }
            Some("--max-mb") => {
                max_mb = args
                    .next()
                    .and_then(|v| v.to_str().and_then(|s| s.parse().ok()))
                    .filter(|n| (1..=1024).contains(n))
                    .ok_or("--max-mb 必须是 1 到 1024 的整数")?
            }
            Some("--cache") if !watch => cache = true,
            Some("--amsi") => use_amsi = true,
            Some("--defender") => use_defender = true,
            Some("--json") if !watch => {
                json_out = Some(args.next().ok_or("--json 缺少文件路径")?.into())
            }
            Some("--html") if !watch => {
                html_out = Some(args.next().ok_or("--html 缺少文件路径")?.into())
            }
            Some("--popup") if watch => popup = true,
            Some("--auto") if watch => auto = true,
            Some("--background") if watch => background = true,
            Some(s) if s.starts_with("--") => return Err(format!("未知参数: {s}\n{USAGE}")),
            _ => targets.push(PathBuf::from(arg)),
        }
    }
    if targets.is_empty() {
        return Err(USAGE.into());
    }
    Ok(Options {
        watch,
        popup,
        auto,
        background,
        targets,
        rules,
        hashes,
        hashes_explicit,
        max_bytes: max_mb * 1024 * 1024,
        cache,
        use_amsi,
        use_defender,
        json_out,
        html_out,
    })
}

fn print_hit(hit: &HitReport) {
    println!(
        "[{}] {}",
        if hit.malicious { "恶意" } else { "可疑" },
        hit.label
    );
    for r in &hit.reasons {
        println!("    - {r}");
    }
    println!("    - SHA-256: {}", hit.sha256);
}

/// 程序版本、大小上限、规则、哈希库、免疫记忆任一变化，缓存整体失效。
fn epoch(opts: &Options) -> Result<u64, String> {
    let mut all = format!("{} {}", env!("CARGO_PKG_VERSION"), opts.max_bytes).into_bytes();
    let mut files: Vec<PathBuf> = std::fs::read_dir(&opts.rules)
        .map_err(|e| format!("读取规则目录失败: {e}"))?
        .flatten()
        .map(|e| e.path())
        .collect();
    files.sort();
    files.push(opts.hashes.clone());
    let base = quarantine::base()?;
    files.push(base.join("immune.txt"));
    files.push(base.join("trusted.txt"));
    for f in files {
        let data = std::fs::read(&f).unwrap_or_default();
        all.extend_from_slice(&immune::digest(&data));
    }
    let d = immune::digest(&all);
    Ok(u64::from_le_bytes([
        d[0], d[1], d[2], d[3], d[4], d[5], d[6], d[7],
    ]))
}

fn run_scan() -> Result<Option<sentinel_core::scanner::Stats>, String> {
    let opts = parse_args()?;
    // 未显式指定 --hashes 时，若文件缺失则退化为仅跑 YARA 规则
    let hashes = load_hashes(&opts.hashes, !opts.hashes_explicit)?;
    let rules = load_rules(&opts.rules)?;
    let mut engine = Engine::new(&rules, &hashes, opts.max_bytes, Duration::from_secs(30));
    engine.use_amsi = opts.use_amsi;
    engine.use_defender = opts.use_defender;
    engine.memory = Memory::load()?;
    if opts.watch {
        watch::run(&mut engine, &opts)?;
        return Ok(None);
    }
    let cache_file = if opts.cache {
        let file = quarantine::base()?.join("scan-cache.txt");
        engine.cache = Some(ScanCache::load(&file, 500_000, epoch(&opts)?));
        Some(file)
    } else {
        None
    };
    let mut collected_hits: Vec<HitReport> = Vec::new();
    for target in &opts.targets {
        if let Err(e) = engine.scan_path_tree(target, &mut |hit| {
            print_hit(hit);
            if opts.json_out.is_some() || opts.html_out.is_some() {
                collected_hits.push(hit.clone());
            }
        }) {
            engine.stats.errors += 1;
            println!("[错误] {e}");
        }
    }
    if let Some(ref p) = opts.json_out {
        report::write_json(p, &engine.stats, &collected_hits)?;
        println!("已导出 JSON 报告: {}", show(p));
    }
    if let Some(ref p) = opts.html_out {
        report::write_html(p, &engine.stats, &collected_hits)?;
        println!("已导出 HTML 报告: {}", show(p));
    }
    if let (Some(cache), Some(file)) = (&engine.cache, cache_file) {
        if let Err(e) = cache.save(&file) {
            eprintln!("[警告] 保存缓存失败: {e}");
        }
    }
    Ok(Some(engine.stats))
}

fn run_shred(args: &[std::ffi::OsString]) -> Result<(), String> {
    let mut target: Option<PathBuf> = None;
    let mut passes: usize = 3;
    let mut allow_reboot = false;
    let mut confirmed = false;
    let mut allow_unlock = false;
    let mut iter = args.iter().skip(1);
    while let Some(arg) = iter.next() {
        match arg.to_str() {
            Some("--passes") => {
                passes = iter
                    .next()
                    .and_then(|v| v.to_str().and_then(|s| s.parse().ok()))
                    .filter(|n| (1..=7).contains(n))
                    .ok_or("--passes 必须是 1 到 7 的整数")?;
            }
            Some("--reboot") => allow_reboot = true,
            Some("--unlock") => allow_unlock = true,
            Some("--yes") => confirmed = true,
            Some(s) if s.starts_with("--") => return Err(format!("未知参数: {s}\n{USAGE}")),
            _ if target.is_none() => target = Some(PathBuf::from(arg)),
            _ => return Err(USAGE.into()),
        }
    }
    let path = target.ok_or(USAGE)?;
    if !confirmed {
        return Err(
            "粉碎操作不可逆！请确认路径无误后显式加上 --yes 执行。\n提示：不确定时建议先用 sentinel quarantine 隔离。"
                .into(),
        );
    }
    match shredder::shred_file(&path, passes, allow_reboot, allow_unlock)? {
        ShredOutcome::Shredded { passes, bytes } => {
            println!("已粉碎: {}（{bytes} 字节，覆写 {passes} 轮）", show(&path));
            println!("注意: 若文件位于 SSD，磨损均衡可能导致历史物理块残留。");
        }
        ShredOutcome::ScheduledOnReboot => {
            println!(
                "文件当前被占用，已通过官方 MoveFileExW 安排在下次重启后删除: {}",
                show(&path)
            );
        }
    }
    Ok(())
}

fn sample(path: &std::ffi::OsStr) -> Result<(Vec<u8>, String), String> {
    let path = Path::new(path);
    let meta =
        std::fs::symlink_metadata(path).map_err(|e| format!("无法访问 {}: {e}", show(path)))?;
    if !meta.is_file() || meta.len() > 512 * 1024 * 1024 {
        return Err("只能处理不超过 512 MB 的普通文件".into());
    }
    let data = std::fs::read(path).map_err(|e| format!("读取失败: {e}"))?;
    Ok((
        data,
        path.file_name()
            .unwrap_or_default()
            .to_string_lossy()
            .into_owned(),
    ))
}

fn main() -> ExitCode {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    if let Some(cmd) = args.first().and_then(|s| s.to_str()) {
        match cmd {
            "posture" if args.len() == 1 => {
                if let Ok(exe) = std::env::current_exe() {
                    if let Some(base) = exe.parent() {
                        posture::print_report(base);
                        return ExitCode::SUCCESS;
                    }
                }
                eprintln!("无法确定程序目录");
                return ExitCode::from(2);
            }
            "protect-init" if args.len() == 1 => {
                return match std::env::current_exe()
                    .map_err(|e| e.to_string())
                    .and_then(|exe| integrity::init_baseline(&exe))
                {
                    Ok(n) => {
                        println!("已建立完整性基线，共记录 {n} 个核心文件。");
                        ExitCode::SUCCESS
                    }
                    Err(e) => {
                        eprintln!("{e}");
                        ExitCode::from(2)
                    }
                };
            }
            "protect-check" if args.len() == 1 || (args.len() == 2 && args[1] == "--popup") => {
                let popup = args.len() == 2;
                return match integrity::verify_baseline() {
                    Ok(r) if r.is_clean() => {
                        println!("完整性校验通过: {} 个核心文件完好。", r.checked);
                        ExitCode::SUCCESS
                    }
                    Ok(r) => {
                        eprintln!("[告警] 检测到核心文件异常!");
                        for p in &r.modified {
                            eprintln!("  - 被篡改: {p}");
                        }
                        for p in &r.missing {
                            eprintln!("  - 缺失或不可读: {p}");
                        }
                        for p in &r.added {
                            eprintln!("  - 新增的规则文件: {p}");
                        }
                        if popup {
                            watch::alert(format!(
                                "Sentinel 核心文件异常：篡改 {}，缺失 {}，新增 {}。\n请运行 sentinel protect-check 查看。",
                                r.modified.len(),
                                r.missing.len(),
                                r.added.len()
                            ));
                        }
                        ExitCode::from(1)
                    }
                    Err(e) => {
                        eprintln!("{e}");
                        ExitCode::from(2)
                    }
                };
            }
            "shred" => {
                return match run_shred(&args) {
                    Ok(()) => ExitCode::SUCCESS,
                    Err(e) => {
                        eprintln!("{e}");
                        ExitCode::from(2)
                    }
                };
            }
            "quarantine" | "list" | "restore" | "learn" | "trust" | "forget" | "immunity" => {
                let res = match (cmd, args.len()) {
                    ("quarantine", 2) => quarantine::add(Path::new(&args[1])),
                    ("list", 1) => quarantine::list(),
                    ("restore", 2) => quarantine::restore(&args[1].to_string_lossy()),
                    ("learn", 2) => {
                        sample(&args[1]).and_then(|(data, name)| immune::learn(&data, &name))
                    }
                    ("trust", 2) => sample(&args[1]).and_then(|(data, name)| {
                        let hash = sentinel_core::util::hex(&immune::digest(&data));
                        immune::forget(&hash, Some(&name))?;
                        println!("已信任: {}", clean(&name));
                        Ok(())
                    }),
                    ("forget", 2) => {
                        let hash = args[1].to_string_lossy().to_ascii_lowercase();
                        if hash.len() == 64 {
                            immune::forget(&hash, None).map(|_| println!("已删除"))
                        } else {
                            Err("需要完整的 64 位 SHA-256，用 immunity 查看".into())
                        }
                    }
                    ("immunity", 1) => immune::show_memory(),
                    _ => Err(USAGE.into()),
                };
                return match res {
                    Ok(()) => ExitCode::SUCCESS,
                    Err(e) => {
                        eprintln!("{e}");
                        ExitCode::from(2)
                    }
                };
            }
            _ => {}
        }
    }

    match run_scan() {
        Ok(None) => ExitCode::SUCCESS,
        Ok(Some(s)) => {
            println!(
                "\n完成: 扫描 {}，命中 {}，跳过 {}，链接未跟随 {}，信任 {}，缓存跳过 {}，错误 {}",
                s.scanned, s.hits, s.skipped, s.links, s.trusted, s.cached, s.errors
            );
            ExitCode::from(if s.hits > 0 {
                1
            } else if s.errors > 0 || s.skipped > 0 {
                2
            } else {
                0
            })
        }
        Err(e) => {
            eprintln!("{e}");
            ExitCode::from(2)
        }
    }
}
