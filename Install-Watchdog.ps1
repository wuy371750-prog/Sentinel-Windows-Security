# 合规守护（崩溃/被杀后自动恢复监视 + 定期校验自身完整性）。
# 使用 Windows 官方计划任务，不隐藏进程、不挂钩系统、不阻碍管理员随时卸载。
# 移除命令: .\Uninstall-Watchdog.ps1
param([switch]$Auto)
$ErrorActionPreference = 'Stop'
$exe = Join-Path $PSScriptRoot 'sentinel.exe'
if (-not (Test-Path -LiteralPath $exe)) { throw '找不到 sentinel.exe，请先执行 build_and_verify.ps1 编译。' }

Write-Host '==> [1/3] 建立核心文件完整性基线'
& $exe protect-init

$downloads = (New-Object -ComObject Shell.Application).NameSpace('shell:Downloads').Self.Path
$folders = @($downloads, [Environment]::GetFolderPath('Desktop')) | Where-Object { $_ -and (Test-Path -LiteralPath $_) }
$argText = 'watch ' + (($folders | ForEach-Object { '"' + $_.TrimEnd('\') + '"' }) -join ' ') + ' --popup --background'
if ($Auto) { $argText += ' --auto' }

$user = [Security.Principal.WindowsIdentity]::GetCurrent().Name
$principal = New-ScheduledTaskPrincipal -UserId $user -LogonType Interactive -RunLevel Limited

Write-Host '==> [2/3] 注册崩溃自动重启的监视任务（Sentinel Watchdog）'
$watchAction = New-ScheduledTaskAction -Execute $exe -Argument $argText -WorkingDirectory $PSScriptRoot
# “失败后重启”设置不保证在进程被结束后生效，所以再加一个每分钟触发器：
# 监视还在运行时被 IgnoreNew 忽略，已经退出则在 1 分钟内重新启动。
$watchTrigger = @(
  (New-ScheduledTaskTrigger -AtLogOn -User $user),
  (New-ScheduledTaskTrigger -Once -At (Get-Date) -RepetitionInterval (New-TimeSpan -Minutes 1))
)
# 与简单版监视任务二选一，避免同时运行两个监视进程。
Unregister-ScheduledTask -TaskName 'Sentinel Watch' -Confirm:$false -ErrorAction SilentlyContinue
$watchSettings = New-ScheduledTaskSettingsSet `
  -ExecutionTimeLimit ([TimeSpan]::Zero) `
  -AllowStartIfOnBatteries `
  -DontStopIfGoingOnBatteries `
  -RestartCount 999 `
  -RestartInterval (New-TimeSpan -Minutes 1) `
  -MultipleInstances IgnoreNew
Register-ScheduledTask -TaskName 'Sentinel Watchdog' -Action $watchAction -Trigger $watchTrigger -Principal $principal -Settings $watchSettings -Force | Out-Null

Write-Host '==> [3/3] 注册每小时一次的完整性校验任务（Sentinel Integrity Check）'
$chkAction = New-ScheduledTaskAction -Execute $exe -Argument 'protect-check --popup' -WorkingDirectory $PSScriptRoot
$chkTrigger = New-ScheduledTaskTrigger -Once -At (Get-Date).AddMinutes(1) -RepetitionInterval (New-TimeSpan -Hours 1)
Register-ScheduledTask -TaskName 'Sentinel Integrity Check' -Action $chkAction -Trigger $chkTrigger -Principal $principal -Settings $watchSettings -Force | Out-Null

Start-ScheduledTask -TaskName 'Sentinel Watchdog'
Write-Host "完成！已启用合规守护与完整性校验。随时可运行 .\Uninstall-Watchdog.ps1 彻底卸载。"
