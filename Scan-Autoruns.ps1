# 只读检查开机自启位置：列出未通过签名验证的项目，并用 sentinel 扫描对应文件。不删除任何东西。
$ErrorActionPreference = 'Continue'
$exe = Join-Path $PSScriptRoot 'sentinel.exe'
$items = New-Object System.Collections.Generic.List[object]
function Add-Item2($Source, $Name, $Command) {
  if ($Command) { $items.Add([pscustomobject]@{ Source = $Source; Name = $Name; Command = [string]$Command }) }
}
# 从命令行中取出程序路径
function Get-Target([string]$Command) {
  $c = [Environment]::ExpandEnvironmentVariables($Command).Trim()
  $c = $c -replace '^\\\?\?\\', '' -replace '^\\SystemRoot', $env:SystemRoot -replace '^system32\\', "$env:SystemRoot\system32\"
  if ($c -match '^"([^"]+)"') { $p = $Matches[1] }
  elseif ($c -match '^(.+?\.(exe|dll|sys|bat|cmd|vbs|js|ps1|scr|com))(\s|$)') { $p = $Matches[1] }
  else { $p = ($c -split '\s+')[0] }
  if (-not $p) { return }
  if (Test-Path -LiteralPath $p -PathType Leaf) { return (Resolve-Path -LiteralPath $p).ProviderPath }
  $found = Get-Command $p -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
  if ($found) { return $found.Source }
}

foreach ($hive in 'HKLM:\SOFTWARE', 'HKCU:\SOFTWARE', 'HKLM:\SOFTWARE\WOW6432Node') {
  foreach ($leaf in 'Run', 'RunOnce') {
    $key = Get-Item -LiteralPath "$hive\Microsoft\Windows\CurrentVersion\$leaf" -ErrorAction SilentlyContinue
    if ($key) { foreach ($n in $key.GetValueNames()) { Add-Item2 $key.Name $n $key.GetValue($n) } }
  }
}
$shell = New-Object -ComObject WScript.Shell
foreach ($dir in [Environment]::GetFolderPath('Startup'), [Environment]::GetFolderPath('CommonStartup')) {
  Get-ChildItem -LiteralPath $dir -File -ErrorAction SilentlyContinue | Where-Object Name -ne 'desktop.ini' | ForEach-Object {
    if ($_.Extension -eq '.lnk') {
      $l = $shell.CreateShortcut($_.FullName)
      Add-Item2 '启动文件夹' $_.Name ('"{0}" {1}' -f $l.TargetPath, $l.Arguments)
    } else { Add-Item2 '启动文件夹' $_.Name ('"{0}"' -f $_.FullName) }
  }
}
Get-ScheduledTask -ErrorAction SilentlyContinue | Where-Object State -ne 'Disabled' | ForEach-Object {
  foreach ($a in $_.Actions) {
    if ($a.Execute) { Add-Item2 '计划任务' ($_.TaskPath + $_.TaskName) ('"{0}" {1}' -f $a.Execute.Trim('"'), $a.Arguments) }
  }
}
Get-CimInstance Win32_Service -ErrorAction SilentlyContinue | Where-Object StartMode -eq 'Auto' |
  ForEach-Object { Add-Item2 '服务' $_.Name $_.PathName }
Get-CimInstance -Namespace root\subscription -ClassName CommandLineEventConsumer -ErrorAction SilentlyContinue |
  ForEach-Object { Add-Item2 'WMI 订阅' $_.Name $_.CommandLineTemplate }
Get-CimInstance -Namespace root\subscription -ClassName ActiveScriptEventConsumer -ErrorAction SilentlyContinue |
  ForEach-Object { Add-Item2 'WMI 脚本订阅（请人工检查）' $_.Name $(if ($_.ScriptText) { $_.ScriptText } else { $_.ScriptFileName }) }

$targets = @{}
$report = foreach ($i in $items) {
  $path = Get-Target $i.Command
  $status = '找不到文件'
  if ($path) {
    $targets[$path] = $true
    $status = [string](Get-AuthenticodeSignature -LiteralPath $path).Status
  }
  # 脚本宿主本身有微软签名，真正的内容在参数里
  $hosted = $i.Command -match '(?i)\b(powershell|pwsh|cmd|wscript|cscript|mshta|rundll32|regsvr32)(\.exe)?\b'
  if ($status -ne 'Valid' -or $hosted -or $i.Source -like 'WMI*') {
    [pscustomobject]@{ 来源 = $i.Source; 名称 = $i.Name; 签名 = $status; 脚本宿主 = [bool]$hosted; 命令 = $i.Command }
  }
}
Write-Host "共 $($items.Count) 个自启项，以下 $(@($report).Count) 个值得人工看一下（不代表恶意）："
$report | Format-List | Out-String -Width 200 | Write-Host
if (Test-Path -LiteralPath $exe) {
  $paths = @($targets.Keys | Sort-Object)
  for ($n = 0; $n -lt $paths.Count; $n += 50) {
    $batch = $paths[$n..([Math]::Min($n + 49, $paths.Count - 1))]
    & $exe scan @batch
  }
} else { Write-Warning '找不到 sentinel.exe，只做了签名检查。' }
