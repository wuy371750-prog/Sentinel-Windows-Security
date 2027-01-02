# 下载 MalwareBazaar 最近样本哈希并合并进 hashes.txt。需要免费的 Auth-Key（https://auth.abuse.ch）。
# -CsvPath 可导入已经下载好的 CSV。
param([string]$CsvPath)
$ErrorActionPreference = 'Stop'
[Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
$tmp = Join-Path ([IO.Path]::GetTempPath()) ('sentinel-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $tmp | Out-Null
try {
  if (-not $CsvPath) {
    $secure = Read-Host '粘贴 Auth-Key 后回车' -AsSecureString
    $key = (New-Object Net.NetworkCredential('', $secure)).Password.Trim()
    if ($key -notmatch '^[A-Za-z0-9]+$') { throw 'Auth-Key 格式不对。' }
    $CsvPath = Join-Path $tmp 'recent.csv'
    try {
      Invoke-WebRequest -Uri "https://mb-api.abuse.ch/v2/files/exports/$key/recent.csv" -OutFile $CsvPath -UseBasicParsing
    } catch { throw '下载失败，请检查网络和 Auth-Key。' }
  }
  $target = Join-Path $PSScriptRoot 'hashes.txt'
  $map = [ordered]@{}
  if (Test-Path -LiteralPath $target) {
    foreach ($line in Get-Content -LiteralPath $target -Encoding UTF8) {
      if ($line -match '^\s*([0-9a-fA-F]{64})\s*(?:,(.*))?$') { $map[$Matches[1].ToLower()] = "$($Matches[2])".Trim() }
    }
  }
  $before = $map.Count
  $found = 0
  foreach ($line in Get-Content -LiteralPath $CsvPath -Encoding UTF8) {
    if ($line.StartsWith('#')) { continue }
    $f = [regex]::Matches($line, '"([^"]*)"')
    if ($f.Count -lt 2) { continue }
    $sha = $f[1].Groups[1].Value.Trim().ToLower()
    if ($sha -notmatch '^[0-9a-f]{64}$') { continue }
    $name = 'MalwareBazaar'
    if ($f.Count -gt 8 -and $f[8].Groups[1].Value -notin @('', 'n/a')) { $name = 'MB:' + $f[8].Groups[1].Value }
    $map[$sha] = $name
    $found++
  }
  if ($found -eq 0) { throw '下载内容里没有任何 SHA-256，hashes.txt 未改动。' }
  $out = @('# sha256,名称') + @($map.GetEnumerator() | ForEach-Object { "$($_.Key),$($_.Value)" })
  $new = "$target.new"
  Set-Content -LiteralPath $new -Value $out -Encoding UTF8
  Move-Item -LiteralPath $new -Destination $target -Force
  Write-Host "完成: 新增 $($map.Count - $before) 条，总计 $($map.Count) 条。请重启监视并运行 .\sentinel.exe protect-init"
} finally {
  Remove-Item -LiteralPath $tmp -Recurse -Force -ErrorAction SilentlyContinue
}
