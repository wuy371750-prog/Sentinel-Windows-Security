# 扫描当前运行中进程的程序文件（不扫描内存）。普通权限下看不到部分系统进程。
$exe = Join-Path $PSScriptRoot 'sentinel.exe'
$paths = @(Get-Process | ForEach-Object { try { $_.Path } catch {} } | Where-Object { $_ } | Sort-Object -Unique)
Write-Host "共 $($paths.Count) 个程序文件"
for ($i = 0; $i -lt $paths.Count; $i += 50) {
  $batch = $paths[$i..([Math]::Min($i + 49, $paths.Count - 1))]
  & $exe scan @batch
}
