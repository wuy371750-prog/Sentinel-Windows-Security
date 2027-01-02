# Sentinel 0.10.0

基于 Rust 的 Windows 安全研究项目：恶意软件扫描、YARA 检测、文件监视、隔离与完整性校验。

**实验性项目，不是可投入生产的杀毒软件。请保持 Microsoft Defender 开启。**

本版修复了 0.9.0 无法编译的问题，并增加解锁粉碎、守护拉起和防篡改安装。详见 CHANGES.md。

## 组件状态
| 组件 | 状态 |
|---|---|
| 扫描：SHA-256、YARA-X、ZIP、PE 提示 | 可用（Linux、Wine 中测过） |
| 隔离与还原、免疫记忆 | 可用（Linux、Wine 中测过） |
| 实时监视 `watch` | 可用（Linux、Wine 中测过）；弹窗、后台运行仅 Windows，未运行过 |
| PowerShell 脚本 | 语法检查通过，未实际运行 |
| `sentinel-svc` | 待机原型；`minifilter-port` 特性可编译，从未连接过驱动 |
| 内核驱动 `driver/` | 研究骨架，未编译、未签名，不要安装 |
| AMSI `amsi/` | 接口骨架，不扫描内容 |
| 自我保护、PPL、ELAM | 未实现 |

`sentinel.exe` 在 Linux 上交叉编译（MinGW），未签名。扫描、隔离、完整性校验、粉碎已在 Wine 中测过；`--unlock` 的“查找占用进程”依赖 Restart Manager，Wine 未实现，**尚未验证**。尚未在真实 Windows 上运行，PowerShell 脚本未运行过。请先在虚拟机里试。

## 使用
在本文件夹打开 PowerShell（程序读取旁边的 `rules\` 和 `hashes.txt`）：

    .\sentinel.exe scan "$env:USERPROFILE\Downloads"
    .\sentinel.exe watch "$env:USERPROFILE\Downloads" --popup      # Ctrl+C 停止
    .\sentinel.exe quarantine <文件> | list | restore <编号>
    .\sentinel.exe learn <文件> | trust <文件> | immunity | forget <SHA-256>

脚本（首次需 `Unblock-File .\*.ps1`，用 `powershell -ExecutionPolicy RemoteSigned -File` 运行）：
- `Install-Watch.ps1 [-Auto]` / `Uninstall-Watch.ps1`：登录自启监视下载和桌面
- `Scan-Autoruns.ps1`：检查开机自启项（只读）
- `.\sentinel.exe scan --cache <文件夹>`：跳过未变化的干净文件
- `Scan-Running.ps1`：扫描运行中进程的程序文件（不扫内存）
- `Update-Rules.ps1 [-ExpectedSha256 <哈希>]`：核对哈希后安装开源规则

退出码：0 成功或未发现；1 有命中；2 出错或扫描不完整。

## 行为说明
- 只有哈希库或抗体的**精确命中**才会在 `--auto` 下自动隔离；规则、相似度只告警。
- PE 的 RWX、高熵、大尾部数据单独出现只显示“提示”，不算命中。
- 抗体只由你的明确操作产生；`restore` 会撤销对应抗体。
- 监视是落地后扫描（约 4 秒后），不能阻止立即运行。启动前已有的文件不重扫。
- 隔离区的 XOR 只是改写，不是加密。记忆和日志在 `%LOCALAPPDATA%\Sentinel`，同权限程序可篡改。
- 拒绝隔离 Windows 与 Program Files 目录、程序本身和 rules 目录中的文件。
- 随附规则只够自测。第三方规则各有许可证，不要直接再分发。

## 自测
    mkdir t; Set-Content t\a.txt 'SENTINEL-HARMLESS-TEST-MARKER'
    .\sentinel.exe scan t      # 应报告 1 个“恶意”

## 从源码构建
安装 Rust 后运行 `build_and_verify.ps1`。原创代码 MIT，依赖和第三方规则遵循各自许可证。

## 0.7.0 新增合规能力
```powershell
.\sentinel.exe posture                              # 六边形防御态势报告（只读）
.\sentinel.exe protect-init                         # 建立核心文件 SHA-256 完整性基线
.\sentinel.exe protect-check                        # 校验是否被篡改或缺失
.\sentinel.exe shred <文件> --yes                   # 3 轮覆写强行粉碎普通文件
.\sentinel.exe shred <占用中的文件> --unlock --yes     # 结束占用进程后粉碎（未保存的数据会丢失）
.\sentinel.exe shred <锁定文件> --reboot --yes      # 官方 MoveFileExW 安排下次重启删除
.\Install-Watchdog.ps1 [-Auto]                      # 监视退出后 1 分钟内重新启动 + 每小时校验
.\Install-Protected.ps1                             # 管理员：装到 Program Files，普通权限无法改写
.\Uninstall-Watchdog.ps1                            # 一键干净卸载
```

## 合规与安全边界（绝不越线）
- **没有“赖着不死/禁止卸载”**：守护仅使用 Windows 官方计划任务的触发器和重启策略，不隐藏进程、不挂钩系统、不阻止管理员随时用 `Uninstall-Watchdog.ps1` 彻底移除。
- **没有内核级强删句柄**：粉碎机拒绝系统目录、多硬链接文件、`sentinel.exe` 与 `rules/`，必须显式带 `--yes`；遇到锁定文件仅通过官方 `MoveFileExW(MOVEFILE_DELAY_UNTIL_REBOOT)` 处理。
- **没有虚假“六边形满分”**：`posture` 只检查本机真实状态；个人开源项目无法替代卡巴斯基的全球云查杀网络、微软 ELAM/PPL 签名或 WHQL 驱动。
