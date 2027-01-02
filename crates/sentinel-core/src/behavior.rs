//! 轻量行为规则引擎（受 Sigma 启发，纯 Rust 零依赖）。
//! 用于评估“父进程 + 进程名 + 命令行”组合，供持久化脚本 / 未来的 ETW 与 Minifilter 事件调用。

#[derive(Debug, Clone)]
pub struct ProcessEvent {
    pub parent_image: String,
    pub image: String,
    pub command_line: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BehaviorAlert {
    pub rule_id: &'static str,
    pub severity: &'static str,
    pub title: &'static str,
    pub evidence: String,
}

fn contains_ci(haystack: &str, needle: &str) -> bool {
    haystack
        .to_ascii_lowercase()
        .contains(&needle.to_ascii_lowercase())
}

fn ends_with_ci(haystack: &str, suffix: &str) -> bool {
    haystack
        .to_ascii_lowercase()
        .ends_with(&suffix.to_ascii_lowercase())
}

pub fn evaluate_process(ev: &ProcessEvent) -> Vec<BehaviorAlert> {
    let mut alerts = Vec::new();
    let cmd = ev.command_line.as_str();

    // 规则 1：Office 应用拉起脚本/命令行解释器
    let office_parents = ["winword.exe", "excel.exe", "powerpnt.exe", "outlook.exe"];
    let shell_children = [
        "powershell.exe",
        "pwsh.exe",
        "cmd.exe",
        "wscript.exe",
        "cscript.exe",
        "mshta.exe",
    ];
    if office_parents
        .iter()
        .any(|p| ends_with_ci(&ev.parent_image, p))
        && shell_children.iter().any(|c| ends_with_ci(&ev.image, c))
    {
        alerts.push(BehaviorAlert {
            rule_id: "BHV-001",
            severity: "high",
            title: "Office 进程拉起脚本/命令行解释器",
            evidence: format!("{} -> {} | {cmd}", ev.parent_image, ev.image),
        });
    }

    // 规则 2：PowerShell 编码命令 + 隐藏/绕过
    if (ends_with_ci(&ev.image, "powershell.exe") || ends_with_ci(&ev.image, "pwsh.exe"))
        && (contains_ci(cmd, "-enc ") || contains_ci(cmd, "-encodedcommand"))
        && (contains_ci(cmd, "-w hidden")
            || contains_ci(cmd, "-windowstyle hidden")
            || contains_ci(cmd, "-ep bypass")
            || contains_ci(cmd, "-executionpolicy bypass"))
    {
        alerts.push(BehaviorAlert {
            rule_id: "BHV-002",
            severity: "high",
            title: "PowerShell 使用编码命令并伴随隐藏或绕过策略",
            evidence: cmd.to_string(),
        });
    }

    // 规则 3：常见 LOLBin 远端下载/无文件执行
    if ends_with_ci(&ev.image, "certutil.exe") && contains_ci(cmd, "-urlcache") {
        alerts.push(BehaviorAlert {
            rule_id: "BHV-003",
            severity: "medium",
            title: "certutil 用于下载远端文件",
            evidence: cmd.to_string(),
        });
    }
    if ends_with_ci(&ev.image, "mshta.exe")
        && (contains_ci(cmd, "http://")
            || contains_ci(cmd, "https://")
            || contains_ci(cmd, "javascript:"))
    {
        alerts.push(BehaviorAlert {
            rule_id: "BHV-004",
            severity: "high",
            title: "mshta 执行远端地址或内联脚本",
            evidence: cmd.to_string(),
        });
    }
    if ends_with_ci(&ev.image, "regsvr32.exe")
        && contains_ci(cmd, "/s")
        && (contains_ci(cmd, "http://")
            || contains_ci(cmd, "https://")
            || contains_ci(cmd, "scrobj.dll"))
    {
        alerts.push(BehaviorAlert {
            rule_id: "BHV-005",
            severity: "high",
            title: "regsvr32 静默加载远端脚本组件 (Squiblydoo)",
            evidence: cmd.to_string(),
        });
    }

    // 规则 4：卷影副本删除（典型勒索软件前兆）
    if (ends_with_ci(&ev.image, "vssadmin.exe")
        && contains_ci(cmd, "delete")
        && contains_ci(cmd, "shadows"))
        || (ends_with_ci(&ev.image, "wmic.exe")
            && contains_ci(cmd, "shadowcopy")
            && contains_ci(cmd, "delete"))
    {
        alerts.push(BehaviorAlert {
            rule_id: "BHV-006",
            severity: "critical",
            title: "疑似尝试删除 Windows 卷影副本（勒索软件常见特征）",
            evidence: cmd.to_string(),
        });
    }

    alerts
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_office_spawning_powershell() {
        let ev = ProcessEvent {
            parent_image: r"C:\Program Files\Microsoft Office\WINWORD.EXE".into(),
            image: r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe".into(),
            command_line: "powershell.exe -w hidden -enc AAAA".into(),
        };
        let alerts = evaluate_process(&ev);
        assert!(alerts.iter().any(|a| a.rule_id == "BHV-001"));
        assert!(alerts.iter().any(|a| a.rule_id == "BHV-002"));
    }

    #[test]
    fn detects_shadow_copy_deletion() {
        let ev = ProcessEvent {
            parent_image: r"C:\Windows\System32\cmd.exe".into(),
            image: r"C:\Windows\System32\vssadmin.exe".into(),
            command_line: "vssadmin delete shadows /all /quiet".into(),
        };
        let alerts = evaluate_process(&ev);
        assert_eq!(alerts[0].rule_id, "BHV-006");
    }

    #[test]
    fn benign_notepad_does_not_alert() {
        let ev = ProcessEvent {
            parent_image: r"C:\Windows\explorer.exe".into(),
            image: r"C:\Windows\System32\notepad.exe".into(),
            command_line: "notepad.exe notes.txt".into(),
        };
        assert!(evaluate_process(&ev).is_empty());
    }
}
