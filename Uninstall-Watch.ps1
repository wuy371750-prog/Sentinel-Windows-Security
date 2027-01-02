$ErrorActionPreference = 'Stop'
if (Get-ScheduledTask -TaskName 'Sentinel Watch' -ErrorAction SilentlyContinue) {
  Stop-ScheduledTask -TaskName 'Sentinel Watch'
  Unregister-ScheduledTask -TaskName 'Sentinel Watch' -Confirm:$false
  Write-Host '已停止并移除。隔离区和免疫记忆保留。'
} else { Write-Host '未安装。' }
