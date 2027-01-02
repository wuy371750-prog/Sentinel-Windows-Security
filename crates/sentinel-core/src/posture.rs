//! 六边形防御态势评估（只读检查 6 个真实维度，绝不编造评分）。
use crate::integrity;
use crate::quarantine;
use crate::scanner::load_hashes;
use std::fs;
use std::path::Path;

pub struct Axis {
    pub name: &'static str,
    pub status: &'static str,
    pub detail: String,
    pub advice: &'static str,
}

fn count_yar_files(dir: &Path) -> usize {
    fs::read_dir(dir)
        .ok()
        .map(|rd| {
            rd.flatten()
                .map(|e| e.path())
                .filter(|p| {
                    p.is_file()
                        && p.extension().is_some_and(|x| {
                            x.eq_ignore_ascii_case("yar") || x.eq_ignore_ascii_case("yara")
                        })
                })
                .count()
        })
        .unwrap_or(0)
}

fn find_defender() -> bool {
    if let Some(pd) = std::env::var_os("ProgramData") {
        let plat = Path::new(&pd)
            .join("Microsoft")
            .join("Windows Defender")
            .join("Platform");
        if let Ok(entries) = fs::read_dir(plat) {
            if entries
                .flatten()
                .any(|e| e.path().join("MpCmdRun.exe").is_file())
            {
                return true;
            }
        }
    }
    if let Some(pf) = std::env::var_os("ProgramFiles") {
        if Path::new(&pf)
            .join("Windows Defender")
            .join("MpCmdRun.exe")
            .is_file()
        {
            return true;
        }
    }
    false
}

pub fn evaluate(base_dir: &Path) -> Vec<Axis> {
    let mut axes = Vec::with_capacity(6);

    // 1. 哈希情报
    let hash_count = load_hashes(&base_dir.join("hashes.txt"), true)
        .map(|m| m.len())
        .unwrap_or(0);
    axes.push(Axis {
        name: "1. 哈希情报",
        status: if hash_count > 10 {
            "良好"
        } else if hash_count > 0 {
            "基础"
        } else {
            "薄弱"
        },
        detail: format!("hashes.txt 已载入 {hash_count} 条精确哈希"),
        advice: "可定期导入经核实的公开威胁哈希（如 MalwareBazaar）",
    });

    // 2. YARA 规则
    let yar_count = count_yar_files(&base_dir.join("rules"));
    axes.push(Axis {
        name: "2. 规则引擎",
        status: if yar_count >= 2 {
            "良好"
        } else if yar_count == 1 {
            "基础"
        } else {
            "缺失"
        },
        detail: format!("rules 目录含 {yar_count} 个 .yar/.yara 文件"),
        advice: "可用 Update-Rules.ps1 核对 SHA-256 后安装 YARA-Forge core 规则",
    });

    // 3. 启发式与免疫记忆
    let immune_exists = quarantine::base()
        .map(|b| b.join("immune.txt").is_file())
        .unwrap_or(false);
    axes.push(Axis {
        name: "3. 启发式与免疫",
        status: "可用",
        detail: format!(
            "PE 结构检查(RWX/高熵/Overlay)已内置；免疫记忆库={}",
            if immune_exists { "已建立" } else { "为空" }
        ),
        advice: "对确认过的威胁使用 sentinel learn，对误报使用 sentinel trust",
    });

    // 4. 覆盖能力（压缩包/SFX + 持久化脚本）
    let autoruns = base_dir.join("Scan-Autoruns.ps1").is_file();
    axes.push(Axis {
        name: "4. 覆盖与持久化",
        status: if autoruns { "良好" } else { "基础" },
        detail: format!(
            "ZIP/SFX 内存解包已开启；Scan-Autoruns.ps1={}",
            if autoruns { "就绪" } else { "缺失" }
        ),
        advice: "定期运行 Scan-Autoruns.ps1 只读检查启动项/计划任务/服务/WMI",
    });

    // 5. 系统防护联动
    let has_def = find_defender();
    axes.push(Axis {
        name: "5. 系统防护联动",
        status: if has_def { "可用" } else { "待确认" },
        detail: format!(
            "Windows Defender MpCmdRun={}",
            if has_def {
                "已检测到"
            } else {
                "未检测到（非 Windows 或路径不同）"
            }
        ),
        advice: "始终保持 Microsoft Defender 实时防护开启，Sentinel 作第二意见",
    });

    // 6. 自身完整性与韧性
    let (st, det) = match integrity::verify_baseline() {
        Ok(r) if r.is_clean() => ("完好", format!("{} 个核心文件 SHA-256 校验一致", r.checked)),
        Ok(r) => (
            "告警",
            format!(
                "变更 {} 个 / 缺失 {} 个 / 新增 {} 个",
                r.modified.len(),
                r.missing.len(),
                r.added.len()
            ),
        ),
        Err(e) => ("未建立", e),
    };
    axes.push(Axis {
        name: "6. 完整性与韧性",
        status: st,
        detail: det,
        advice: "运行 sentinel protect-init 建立基线；需要崩溃自启请用 Install-Watchdog.ps1",
    });

    axes
}

pub fn print_report(base_dir: &Path) {
    println!(
        "=== Sentinel {} 六边形防御态势 ===",
        env!("CARGO_PKG_VERSION")
    );
    for a in evaluate(base_dir) {
        println!("[{:^4}] {} — {}", a.status, a.name, a.detail);
        if a.status != "良好" && a.status != "完好" {
            println!("       建议: {}", a.advice);
        }
    }
    println!("\n边界提醒: 本工具为合规的用户态第二意见工具，无内核驱动拦截与 PPL，请保持 Defender 开启。");
}
