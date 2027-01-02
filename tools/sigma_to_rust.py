#!/usr/bin/env python3
"""极简零依赖 Sigma YAML 子集转换器：生成可粘贴到 behavior.rs 的 Rust 匹配片段。

支持字段：title, id, level, selection 中的 Image|endswith / CommandLine|contains。
用法：
  python3 tools/sigma_to_rust.py rule.yml
"""
import argparse
import re
from pathlib import Path


def parse_simple_sigma(text: str) -> dict:
    title = re.search(r"^title:\s*(.+)$", text, re.M)
    level = re.search(r"^level:\s*(.+)$", text, re.M)
    rule_id = re.search(r"^id:\s*(.+)$", text, re.M)

    endswith = []
    contains = []
    mode = None
    for line in text.splitlines():
        s = line.strip()
        if s.startswith("Image|endswith:"):
            mode = "endswith"
            continue
        if s.startswith("CommandLine|contains:"):
            mode = "contains"
            continue
        if s.startswith("-") and mode:
            val = s[1:].strip().strip("'\"")
            if mode == "endswith":
                endswith.append(val)
            else:
                contains.append(val)
        elif s and not s.startswith("#"):
            if ":" in s:
                mode = None
    return {
        "title": title.group(1).strip() if title else "Unnamed Sigma Rule",
        "level": level.group(1).strip() if level else "medium",
        "id": rule_id.group(1).strip()[:8] if rule_id else "SIGMA-CUSTOM",
        "endswith": endswith,
        "contains": contains,
    }


def to_rust_snippet(r: dict) -> str:
    img_cond = " || ".join(f'ends_with_ci(&ev.image, "{v}")' for v in r["endswith"]) or "true"
    cmd_cond = " || ".join(f'contains_ci(cmd, "{v}")' for v in r["contains"]) or "true"
    return f"""    if ({img_cond}) && ({cmd_cond}) {{
        alerts.push(BehaviorAlert {{
            rule_id: "{r['id']}",
            severity: "{r['level']}",
            title: "{r['title']}",
            evidence: cmd.to_string(),
        }});
    }}"""


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("rule", help="Sigma YAML 文件路径")
    args = ap.parse_args()
    parsed = parse_simple_sigma(Path(args.rule).read_text(encoding="utf-8"))
    print(to_rust_snippet(parsed))


if __name__ == "__main__":
    main()
