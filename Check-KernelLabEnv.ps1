# 只读检查 Windows 内核安全与检测开发工具链是否齐全
Write-Host '=== 工具链检查（只读） ==='
$checks = @(
  @{ Name = 'rustc'; Cmd = { rustc --version } },
  @{ Name = 'cargo'; Cmd = { cargo --version } },
  @{ Name = 'git'; Cmd = { git --version } },
  @{ Name = 'fltmc'; Cmd = { if (Get-Command fltmc -ErrorAction SilentlyContinue) { '可用' } else { '缺失' } } }
)
foreach ($c in $checks) {
  try {
    $res = & $c.Cmd 2>$null
    Write-Host ("[OK]   {0}: {1}" -f $c.Name, ($res -join ' '))
  } catch {
    Write-Host ("[缺失] {0}" -f $c.Name)
  }
}

$wdkPath = 'C:\Program Files (x86)\Windows Kits\10\Include'
if (Test-Path $wdkPath) {
  $vers = Get-ChildItem $wdkPath -Directory | Select-Object -ExpandProperty Name
  Write-Host ("[OK]   Windows Kits / WDK 版本: {0}" -f ($vers -join ', '))
} else {
  Write-Host '[缺失] 未检测到 C:\Program Files (x86)\Windows Kits\10\Include（请安装 SDK + WDK）'
}

$vswhere = 'C:\Program Files (x86)\Microsoft Visual Studio\Installer\vswhere.exe'
if (Test-Path $vswhere) {
  $vs = & $vswhere -latest -property displayName
  Write-Host ("[OK]   Visual Studio: {0}" -f $vs)
} else {
  Write-Host '[缺失] 未检测到 Visual Studio Installer'
}
