# 手动更新 YARA-Forge core 规则。只有下载内容与你指定的 SHA-256 一致时才安装。
# 第一次不带参数运行：只下载并显示哈希，不安装。请到上游发布页核对后，带 -ExpectedSha256 再运行。
param([string]$ExpectedSha256)
$ErrorActionPreference = 'Stop'
[Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
$url = 'https://github.com/YARAHQ/yara-forge/releases/latest/download/yara-forge-rules-core.zip'
$tmp = Join-Path $env:TEMP ('sentinel-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $tmp | Out-Null
try {
  $zip = Join-Path $tmp 'core.zip'
  Invoke-WebRequest -Uri $url -OutFile $zip -UseBasicParsing
  $actual = (Get-FileHash -LiteralPath $zip -Algorithm SHA256).Hash
  if (-not $ExpectedSha256) {
    Write-Host "下载文件 SHA-256: $actual"
    Write-Host '尚未安装。核对无误后运行: .\Update-Rules.ps1 -ExpectedSha256 <哈希>'
    exit 2
  }
  if ($actual -ne $ExpectedSha256) { throw "哈希不符（实际 $actual），未安装。" }
  Expand-Archive -LiteralPath $zip -DestinationPath $tmp
  $rule = Join-Path $tmp 'packages\core\yara-rules-core.yar'
  if (-not (Test-Path -LiteralPath $rule)) { throw '下载包结构与预期不符，未安装。' }
  Copy-Item -LiteralPath $rule -Destination (Join-Path $PSScriptRoot 'rules\yara-rules-core.yar') -Force
  Write-Host '规则已安装。若监视正在运行，请重启它。'
} finally {
  Remove-Item -LiteralPath $tmp -Recurse -Force -ErrorAction SilentlyContinue
}
