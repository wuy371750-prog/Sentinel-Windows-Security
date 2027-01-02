/*
 * sentinel_amsi.cpp —— 用户态 AMSI 提供程序骨架（无需内核驱动）。
 *
 * 作用：当 PowerShell / WScript / CScript / Office 宏在内存中解码脚本时，
 *       Windows AMSI 会调用 Scan() 把明文缓冲区交给本 COM DLL，再由你转发给 sentinel-svc 扫描。
 *
 * 编译：Visual Studio C++ DLL 项目，链接 ole32.lib，注册到：
 *   HKLM\SOFTWARE\Microsoft\AMSI\Providers\{<你的新 GUID>}
 */
#include <windows.h>
#include <amsi.h>
#include <wrl/implements.h>

class SentinelAmsiProvider
    : public Microsoft::WRL::RuntimeClass<
          Microsoft::WRL::RuntimeClassFlags<Microsoft::WRL::ClassicCom>,
          IAntimalwareProvider> {
public:
    IFACEMETHODIMP Scan(IAmsiStream* stream, AMSI_RESULT* result) override {
        if (!stream || !result) {
            return E_INVALIDARG;
        }
        // 默认放行；接入 Named Pipe (\\.\pipe\SentinelScanPipe) 后将缓冲区发给 sentinel-svc
        *result = AMSI_RESULT_NOT_DETECTED;

        ULONGLONG size = 0;
        ULONG got = 0;
        if (SUCCEEDED(stream->GetAttribute(AMSI_ATTRIBUTE_CONTENT_SIZE, sizeof(size),
                                           reinterpret_cast<PBYTE>(&size), &got)) &&
            size > 0 && size <= 1024 * 1024) {
            // 示例：后续在此处通过 stream->Read(...) 分块读取并送交 sentinel-svc 扫描
        }
        return S_OK;
    }

    IFACEMETHODIMP_(void) CloseSession(ULONGLONG) override {}

    IFACEMETHODIMP DisplayName(LPWSTR* displayName) override {
        if (!displayName) {
            return E_INVALIDARG;
        }
        const wchar_t* name = L"Sentinel AMSI Provider (Lab)";
        size_t bytes = (wcslen(name) + 1) * sizeof(wchar_t);
        *displayName = static_cast<LPWSTR>(CoTaskMemAlloc(bytes));
        if (!*displayName) {
            return E_OUTOFMEMORY;
        }
        memcpy(*displayName, name, bytes);
        return S_OK;
    }
};
