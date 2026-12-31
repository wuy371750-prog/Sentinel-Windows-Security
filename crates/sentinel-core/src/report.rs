//! 结构化扫描报告导出（纯 Rust，零额外依赖）：JSON 与单文件 HTML。
use crate::scanner::{HitReport, Stats};
use std::fs;
use std::path::Path;

fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

fn html_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            c => out.push(c),
        }
    }
    out
}

pub fn render_json(stats: &Stats, hits: &[HitReport]) -> String {
    let mut out = String::new();
    out.push_str("{\n");
    out.push_str(&format!(
        "  \"stats\": {{\"scanned\": {}, \"hits\": {}, \"skipped\": {}, \"links\": {}, \"trusted\": {}, \"cached\": {}, \"errors\": {}}},\n",
        stats.scanned, stats.hits, stats.skipped, stats.links, stats.trusted, stats.cached, stats.errors
    ));
    out.push_str("  \"findings\": [\n");
    for (i, h) in hits.iter().enumerate() {
        let reasons_json: Vec<String> = h
            .reasons
            .iter()
            .map(|r| format!("\"{}\"", json_escape(r)))
            .collect();
        out.push_str(&format!(
            "    {{\"level\": \"{}\", \"exact\": {}, \"label\": \"{}\", \"sha256\": \"{}\", \"reasons\": [{}]}}{}\n",
            if h.malicious { "malicious" } else { "suspicious" },
            h.exact,
            json_escape(&h.label),
            json_escape(&h.sha256),
            reasons_json.join(", "),
            if i + 1 < hits.len() { "," } else { "" }
        ));
    }
    out.push_str("  ]\n}\n");
    out
}

pub fn write_json(path: &Path, stats: &Stats, hits: &[HitReport]) -> Result<(), String> {
    fs::write(path, render_json(stats, hits)).map_err(|e| format!("写入 JSON 报告失败: {e}"))
}

pub fn render_html(stats: &Stats, hits: &[HitReport]) -> String {
    let mut rows = String::new();
    if hits.is_empty() {
        rows.push_str("<p class=\"empty\">本次扫描未发现命中项。</p>");
    } else {
        for h in hits {
            let badge_cls = if h.malicious { "mal" } else { "sus" };
            let badge_txt = if h.malicious { "恶意" } else { "可疑" };
            let mut li = String::new();
            for r in &h.reasons {
                li.push_str(&format!("<li>{}</li>", html_escape(r)));
            }
            rows.push_str(&format!(
                "<article class=\"hit\"><div class=\"hit-head\"><span class=\"badge {badge_cls}\">{badge_txt}</span><strong>{}</strong></div><ul>{li}</ul><div class=\"hash\">SHA-256: {}</div></article>\n",
                html_escape(&h.label),
                html_escape(&h.sha256)
            ));
        }
    }
    format!(
        r#"<!doctype html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<title>Sentinel 扫描报告</title>
<style>
  body {{ font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif; background: #0f172a; color: #e2e8f0; margin: 0; padding: 28px; line-height: 1.5; }}
  .wrap {{ max-width: 920px; margin: 0 auto; }}
  h1 {{ font-size: 22px; margin: 0 0 16px; }}
  .grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(120px, 1fr)); gap: 10px; margin-bottom: 24px; }}
  .card {{ background: #1e293b; border-radius: 10px; padding: 12px 14px; }}
  .num {{ font-size: 24px; font-weight: 700; }}
  .lbl {{ color: #94a3b8; font-size: 12px; }}
  .hit {{ background: #1e293b; border-left: 4px solid #f59e0b; border-radius: 8px; padding: 14px 16px; margin-bottom: 12px; }}
  .hit-head {{ display: flex; align-items: center; gap: 10px; word-break: break-all; }}
  .badge {{ font-size: 12px; font-weight: 700; padding: 2px 8px; border-radius: 999px; color: #0f172a; }}
  .mal {{ background: #f87171; }}
  .sus {{ background: #fbbf24; }}
  ul {{ margin: 10px 0 8px 18px; padding: 0; }}
  .hash {{ font-family: ui-monospace, SFMono-Regular, monospace; font-size: 12px; color: #94a3b8; word-break: break-all; }}
  .empty {{ color: #4ade80; background: #1e293b; padding: 16px; border-radius: 8px; }}
  footer {{ margin-top: 24px; font-size: 12px; color: #64748b; }}
</style>
</head>
<body>
<div class="wrap">
  <h1>Sentinel 0.9.0 扫描报告</h1>
  <div class="grid">
    <div class="card"><div class="num">{}</div><div class="lbl">已扫描</div></div>
    <div class="card"><div class="num">{}</div><div class="lbl">命中</div></div>
    <div class="card"><div class="num">{}</div><div class="lbl">跳过</div></div>
    <div class="card"><div class="num">{}</div><div class="lbl">信任</div></div>
    <div class="card"><div class="num">{}</div><div class="lbl">缓存跳过</div></div>
    <div class="card"><div class="num">{}</div><div class="lbl">错误</div></div>
  </div>
  {rows}
  <footer>本工具为合规的用户态第二意见扫描器，请始终保持 Microsoft Defender 开启。</footer>
</div>
</body>
</html>
"#,
        stats.scanned, stats.hits, stats.skipped, stats.trusted, stats.cached, stats.errors
    )
}

pub fn write_html(path: &Path, stats: &Stats, hits: &[HitReport]) -> Result<(), String> {
    fs::write(path, render_html(stats, hits)).map_err(|e| format!("写入 HTML 报告失败: {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn json_and_html_escape_properly() {
        let stats = Stats {
            scanned: 1,
            hits: 1,
            ..Default::default()
        };
        let hits = vec![HitReport {
            label: "a<script>\"b".into(),
            malicious: true,
            exact: false,
            reasons: vec!["r\nline2".into()],
            sha256: "0".repeat(64),
        }];
        let j = render_json(&stats, &hits);
        assert!(j.contains("a<script>\\\"b"));
        assert!(j.contains("r\\nline2"));
        let h = render_html(&stats, &hits);
        assert!(!h.contains("<script>"));
        assert!(h.contains("&lt;script&gt;"));
    }
}
