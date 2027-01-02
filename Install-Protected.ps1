# 把 Sentinel 装到 Program Files：普通权限的程序无法改写或删除程序和规则。
# 需要管理员 PowerShell。移除：.\Install-Protected.ps1 -Remove
param([switch]$Remove)
$ErrorActionPreference = 'Stop'
$admin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
  [Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $admin) { throw '请在“以管理员身份运行”的 PowerShell 中执行。' }
$dest = Join-Path $env:ProgramFiles 'Sentinel'
if ($Remove) {
  if (Get-ScheduledTask -TaskName 'Sentinel Watch', 'Sentinel Watchdog' -ErrorAction SilentlyContinue) {
    throw '请先运行 Uninstall-Watch.ps1 / Uninstall-Watchdog.ps1。'
  }
  if (Test-Path -LiteralPath $dest) { Remove-Item -LiteralPath $dest -Recurse -Force }
  Write-Host "已删除 $dest"
  return
}
if (-not (Test-Path -LiteralPath (Join-Path $PSScriptRoot 'sentinel.exe'))) { throw '找不到 sentinel.exe' }
New-Item -ItemType Directory -Force -Path $dest, (Join-Path $dest 'rules') | Out-Null
Copy-Item -LiteralPath (Join-Path $PSScriptRoot 'sentinel.exe') -Destination $dest -Force
Copy-Item -LiteralPath (Join-Path $PSScriptRoot 'hashes.txt') -Destination $dest -Force
Copy-Item -Path (Join-Path $PSScriptRoot 'rules\*') -Destination (Join-Path $dest 'rules') -Force
Copy-Item -Path (Join-Path $PSScriptRoot '*.ps1') -Destination $dest -Force
Write-Host "已安装到 $dest。下一步（普通权限即可）："
Write-Host "  powershell -ExecutionPolicy RemoteSigned -File `"$dest\Install-Watchdog.ps1`""
