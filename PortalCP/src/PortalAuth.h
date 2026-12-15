// PortalAuth.h - H3C 本地 portal 认证（同步、带超时、失败不抛异常）
#pragma once

#include <windows.h>
#include <string>

enum class PortalResult
{
    Success = 0,   // 认证成功
    Online,        // 该 IP 已在线（凭据未经验证，但无需重试）
    BadCredential, // 上线失败
    Offline,       // 下线成功
    Unreachable,   // 连不上/超时/DNS
    Error          // 其他 HTTP/TLS 错误
};

struct PortalOutcome
{
    PortalResult result = PortalResult::Error;
    DWORD httpStatus = 0;
    DWORD lastError = 0;
    DWORD elapsedMs = 0;
    WCHAR title[64] = L"";
};

// 同步提交一次认证请求（内部超时约 4 秒）。
// serverUrl 形如 https://10.20.0.1/portal/ ；logoffFirst 为真时先下线再认证。
PortalOutcome PortalSubmit(const std::wstring& serverUrl,
                           const std::wstring& user,
                           const std::wstring& password,
                           bool logoffFirst);

const WCHAR* PortalResultText(PortalResult r);
