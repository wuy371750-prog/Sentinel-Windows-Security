# 0.10.0
- 修复：0.9.0 无法编译（scanner.rs 中一段代码放错了函数，另有生命周期错误）。
- 修复：签名校验和 Defender 复核改用真实路径（此前用净化后的显示名，特殊字符文件名会查错）。
- 修复：粉碎拒绝多硬链接文件，避免连带毁掉其他路径的内容。
- 新增：`shred --unlock` 经 Restart Manager 结束占用进程；不加时会列出占用者。
- 改进：守护任务增加每分钟触发器；完整性校验能发现新增规则文件并弹窗。
- 新增：`Install-Protected.ps1`，安装到 Program Files。
- 清理 clippy 告警。

# 0.9.0（全面工程化升级版）
- **GitHub Actions 云端自动编译与发布**：新增 `.github/workflows/ci.yml`（`windows-latest` 上跑 `fmt`/`clippy`/`test`/`build`）、`release.yml`（打 `v*` 标签自动发布仅含用户态的测试包 + `SHA256SUMS.txt`）、`.gitignore`、`LICENSE`（MIT）、`CONTRIBUTING.md` 及 Issue 模板。
- **高危文档与快捷方式静态检测 (`crates/sentinel-core/src/doc_check.rs`)**：纯 Rust 实现 `.lnk` 快捷方式解析、PDF 高风险标记组合检测（`/JavaScript`/`/JS`/`/OpenAction`/`/Launch`/`/EmbeddedFiles`）、以及 Office OpenXML 宏 (`vbaProject.bin` / `macrosheets`) 与外部远端模板注入检测。
- **结构化报告导出 (`crates/sentinel-core/src/report.rs`)**：新增 `sentinel scan ... --json <文件>` 与 `--html <文件>`（单文件美观报告，严格转义防 XSS）。
- **情报与规则转换工具 (`tools/`)**：新增 `import_malwarebazaar.py`（CSV 导入并去重校验为 `hashes.txt`）与 `sigma_to_rust.py`（Sigma YAML 子集转 `behavior.rs` 规则片段）。
- **内核异步参考增强 (`driver/sentinel_drv_async.c`)**：补充 `PsSetCreateProcessNotifyRoutineEx` 与 `CmRegisterCallbackEx` 审计回调参考开关（默认关闭，仅限快照虚拟机研究）。
