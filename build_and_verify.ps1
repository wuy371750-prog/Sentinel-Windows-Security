# 在 Windows 开发机上按 TEST_PLAN.md 做构建检查。任何一步失败即停止。
$ErrorActionPreference = 'Stop'
Set-Location -LiteralPath $PSScriptRoot
function Step([string[]]$CargoArgs) {
  Write-Host "==> cargo $($CargoArgs -join ' ')"
  & cargo @CargoArgs
  if ($LASTEXITCODE -ne 0) { throw "失败 (退出码 $LASTEXITCODE)" }
}
Step @('fmt','--all','--','--check')
Step @('test','--workspace')
Step @('clippy','--workspace','--all-targets','--','-D','warnings')
Step @('build','--workspace','--release')
Copy-Item -LiteralPath (Join-Path $PSScriptRoot 'target\release\sentinel.exe') -Destination $PSScriptRoot -Force
Write-Host '完成。驱动与 AMSI 不在此脚本范围内，请勿在日常电脑上安装。'
