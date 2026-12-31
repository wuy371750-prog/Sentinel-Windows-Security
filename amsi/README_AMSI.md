# AMSI 提供程序说明

AMSI（Antimalware Scan Interface）运行在**用户态**，不需要内核驱动签名，但能直接抓到 PowerShell、JScript、VBScript 等解码后的内存内容。

落地步骤：
1. 用 Visual Studio 为 `sentinel_amsi.cpp` 生成一个新的 GUID 和完整的 COM `DllGetClassObject` / `DllRegisterServer` 导出。
2. 在 `sentinel-svc` 中添加一个本机命名管道（如 `\\.\pipe\SentinelScanPipe`），严格设置 ACL 防止未授权滥用。
3. 在 `Scan()` 里读取 `IAmsiStream` 内容，设置短超时发送给 `sentinel-svc`；超时或失败时返回 `AMSI_RESULT_NOT_DETECTED`（fail-open）。
