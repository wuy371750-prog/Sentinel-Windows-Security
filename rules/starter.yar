// 起步规则：仅用于验证引擎流程，不代表实际检出能力。
rule Sentinel_Test_Marker
{
  meta:
    description = "Sentinel 自测标记（无害）"
    severity = "malicious"
  strings:
    $m = "SENTINEL-HARMLESS-TEST-MARKER"
  condition:
    $m
}

rule PowerShell_Download_And_Run
{
  meta:
    description = "脚本同时包含下载和动态执行，安装脚本也可能如此，请人工确认"
    severity = "suspicious"
  strings:
    $d1 = "DownloadString" ascii wide nocase
    $d2 = "Invoke-WebRequest" ascii wide nocase
    $e1 = "Invoke-Expression" ascii wide nocase
    $e2 = /\bIEX\b/ ascii wide nocase
  condition:
    filesize < 1MB and any of ($d*) and any of ($e*)
}
