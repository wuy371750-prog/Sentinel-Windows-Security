# 登录时以普通权限启动实时监视（下载和桌面）。用 Uninstall-Watch.ps1 移除。
param([switch]$Auto)   # -Auto: 精确命中（哈希或抗体）时自动隔离
$ErrorActionPreference = 'Stop'
$exe = Join-Path $PSScriptRoot 'sentinel.exe'
if (-not (Test-Path -LiteralPath $exe)) { throw '找不到 sentinel.exe' }
$downloads = (New-Object -ComObject Shell.Application).NameSpace('shell:Downloads').Self.Path
$folders = @($downloads, [Environment]::GetFolderPath('Desktop')) | Where-Object { $_ -and (Test-Path -LiteralPath $_) }
$argText = 'watch ' + (($folders | ForEach-Object { '"' + $_.TrimEnd('\') + '"' }) -join ' ') + ' --popup --background'
if ($Auto) { $argText += ' --auto' }
$user = [Security.Principal.WindowsIdentity]::GetCurrent().Name
$action = New-ScheduledTaskAction -Execute $exe -Argument $argText -WorkingDirectory $PSScriptRoot
$trigger = New-ScheduledTaskTrigger -AtLogOn -User $user
$principal = New-ScheduledTaskPrincipal -UserId $user -LogonType Interactive -RunLevel Limited
$settings = New-ScheduledTaskSettingsSet -ExecutionTimeLimit ([TimeSpan]::Zero) -AllowStartIfOnBatteries `
  -DontStopIfGoingOnBatteries -RestartCount 3 -RestartInterval (New-TimeSpan -Minutes 1)
Register-ScheduledTask -TaskName 'Sentinel Watch' -Action $action -Trigger $trigger -Principal $principal -Settings $settings -Force | Out-Null
Start-ScheduledTask -TaskName 'Sentinel Watch'
Write-Host "已启动。监视: $($folders -join '; ')"
Write-Host "日志: $env:LOCALAPPDATA\Sentinel\watch.log"
