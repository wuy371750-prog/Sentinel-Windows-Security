# 干净移除合规守护与完整性校验任务（不留残留、不阻碍卸载）。
$ErrorActionPreference = 'SilentlyContinue'
# 先停用，避免每分钟触发器在停止后又拉起。
Disable-ScheduledTask -TaskName 'Sentinel Watchdog' | Out-Null
Stop-ScheduledTask -TaskName 'Sentinel Watchdog' | Out-Null
Unregister-ScheduledTask -TaskName 'Sentinel Watchdog' -Confirm:$false | Out-Null
Unregister-ScheduledTask -TaskName 'Sentinel Integrity Check' -Confirm:$false | Out-Null
Write-Host '已干净卸载 Sentinel Watchdog 与 Sentinel Integrity Check。'
