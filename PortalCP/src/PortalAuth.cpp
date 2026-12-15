// PortalAuth.cpp - H3C 本地 portal 认证，逻辑与 tools/portal_verify_schannel.ps1 一致
#include "PortalAuth.h"

#include <winhttp.h>
#include <cctype>
#include <cstdlib>

#pragma comment(lib, "winhttp.lib")

namespace {

// 每次请求的超时：解析 / 连接 / 发送 / 接收，合计约 4 秒，符合"解锁最多等 4 秒"的约定
const DWORD kResolveMs = 1500;
const DWORD kConnectMs = 2500;
const DWORD kSendMs = 4000;
const DWORD kRecvMs = 4000;

std::wstring Utf8ToWide(const std::string& s)
{
    if (s.empty()) return std::wstring();
    int n = MultiByteToWideChar(CP_UTF8, 0, s.c_str(), (int)s.size(), nullptr, 0);
    if (n <= 0) return std::wstring();
    std::wstring w((size_t)n, L'\0');
    MultiByteToWideChar(CP_UTF8, 0, s.c_str(), (int)s.size(), &w[0], n);
    return w;
}

std::wstring GbkToWide(const std::string& s)   // portal 页面是 GBK
{
    if (s.empty()) return std::wstring();
    int n = MultiByteToWideChar(936, 0, s.c_str(), (int)s.size(), nullptr, 0);
    if (n <= 0) return Utf8ToWide(s);
    std::wstring w((size_t)n, L'\0');
    MultiByteToWideChar(936, 0, s.c_str(), (int)s.size(), &w[0], n);
    return w;
}

std::string WideToUtf8(const std::wstring& w)
{
    if (w.empty()) return std::string();
    int n = WideCharToMultiByte(CP_UTF8, 0, w.c_str(), (int)w.size(), nullptr, 0, nullptr, nullptr);
    if (n <= 0) return std::string();
    std::string s((size_t)n, '\0');
    WideCharToMultiByte(CP_UTF8, 0, w.c_str(), (int)w.size(), &s[0], n, nullptr, nullptr);
    return s;
}

std::string UrlEncode(const std::wstring& value)
{
    static const char* hex = "0123456789ABCDEF";
    const std::string s = WideToUtf8(value);
    std::string o;
    for (unsigned char c : s) {
        if (isalnum(c) || c == '-' || c == '_' || c == '.' || c == '~') {
            o += (char)c;
        } else {
            o += '%';
            o += hex[c >> 4];
            o += hex[c & 0x0F];
        }
    }
    return o;
}

struct Target
{
    std::wstring host;
    std::wstring path;      // /portal/logon.cgi
    std::wstring referer;   // https://host/portal/
    std::wstring origin;    // https://host/portal
    INTERNET_PORT port = INTERNET_DEFAULT_HTTPS_PORT;
    bool https = true;
};

bool ParseUrl(const std::wstring& url, Target& t)
{
    std::wstring u = url;
    size_t p = 0;
    if (u.compare(0, 8, L"https://") == 0)      { t.https = true;  p = 8; }
    else if (u.compare(0, 7, L"http://") == 0)  { t.https = false; p = 7; }
    else if (u.find(L"://") == std::wstring::npos) { u = L"https://" + u; p = 8; t.https = true; }
    else return false;   // 不认识的协议

    size_t slash = u.find(L'/', p);
    std::wstring hostport = (slash == std::wstring::npos) ? u.substr(p) : u.substr(p, slash - p);
    t.path = (slash == std::wstring::npos) ? L"/" : u.substr(slash);

    size_t colon = hostport.find(L':');
    if (colon == std::wstring::npos) {
        t.host = hostport;
        t.port = t.https ? INTERNET_DEFAULT_HTTPS_PORT : INTERNET_DEFAULT_HTTP_PORT;
    } else {
        t.host = hostport.substr(0, colon);
        t.port = (INTERNET_PORT)_wtoi(hostport.c_str() + colon + 1);
    }
    if (t.host.empty() || t.port == 0) return false;

    if (t.path.empty() || t.path.back() != L'/') t.path += L'/';
    t.referer = (t.https ? L"https://" : L"http://") + hostport + t.path;
    t.origin = t.referer;
    while (!t.origin.empty() && t.origin.back() == L'/') t.origin.pop_back();
    t.path += L"logon.cgi";
    return true;
}

PortalResult Classify(const std::wstring& page, std::wstring& title)
{
    size_t a = page.find(L"<title>");
    if (a != std::wstring::npos) {
        size_t b = page.find(L"</title>", a);
        if (b != std::wstring::npos) title = page.substr(a + 7, b - a - 7);
    }
    if (page.find(L"恭喜！您已登录成功") != std::wstring::npos) return PortalResult::Success;
    if (page.find(L"您现在处于在线状态") != std::wstring::npos) return PortalResult::Online;
    if (page.find(L"登录失败！请重试") != std::wstring::npos) return PortalResult::BadCredential;
    if (page.find(L"您已成功下线") != std::wstring::npos) return PortalResult::Offline;
    return PortalResult::Error;
}

// 发一次 POST，返回判定结果
PortalOutcome Post(const std::wstring& url, const std::string& body)
{
    PortalOutcome out;
    LARGE_INTEGER freq, t0, t1;
    QueryPerformanceFrequency(&freq);
    QueryPerformanceCounter(&t0);

    Target t;
    if (!ParseUrl(url, t)) { out.result = PortalResult::Error; return out; }

    HINTERNET hs = WinHttpOpen(L"PortalCP/1.0", WINHTTP_ACCESS_TYPE_NO_PROXY,
                               WINHTTP_NO_PROXY_NAME, WINHTTP_NO_PROXY_BYPASS, 0);
    if (!hs) {
        out.result = PortalResult::Unreachable;
        out.lastError = GetLastError();
        return out;
    }
    WinHttpSetTimeouts(hs, kResolveMs, kConnectMs, kSendMs, kRecvMs);

    HINTERNET hc = WinHttpConnect(hs, t.host.c_str(), t.port, 0);
    HINTERNET hr = hc ? WinHttpOpenRequest(hc, L"POST", t.path.c_str(), nullptr,
                                           WINHTTP_NO_REFERER, WINHTTP_DEFAULT_ACCEPT_TYPES,
                                           t.https ? WINHTTP_FLAG_SECURE : 0) : nullptr;
    if (!hr) {
        out.result = PortalResult::Unreachable;
        out.lastError = GetLastError();
        if (hc) WinHttpCloseHandle(hc);
        WinHttpCloseHandle(hs);
        return out;
    }

    // 内网自签证书：必须放宽校验
    DWORD sec = SECURITY_FLAG_IGNORE_UNKNOWN_CA | SECURITY_FLAG_IGNORE_CERT_CN_INVALID
              | SECURITY_FLAG_IGNORE_CERT_DATE_INVALID | SECURITY_FLAG_IGNORE_CERT_WRONG_USAGE;
    WinHttpSetOption(hr, WINHTTP_OPTION_SECURITY_FLAGS, &sec, sizeof(sec));

    // H3C 的 HTTPD 有 SAMEORIGIN 校验，Referer 和 Origin 都要带
    std::wstring headers = L"Content-Type: application/x-www-form-urlencoded\r\n"
                           L"Referer: " + t.referer + L"\r\nOrigin: " + t.origin;
    WinHttpAddRequestHeaders(hr, headers.c_str(), (DWORD)-1L, WINHTTP_ADDREQ_FLAG_ADD);

    BOOL ok = WinHttpSendRequest(hr, WINHTTP_NO_ADDITIONAL_HEADERS, 0,
                                 (LPVOID)body.data(), (DWORD)body.size(), (DWORD)body.size(), 0);
    if (ok) ok = WinHttpReceiveResponse(hr, nullptr);
    if (!ok) {
        out.result = PortalResult::Unreachable;
        out.lastError = GetLastError();
    } else {
        DWORD status = 0, len = sizeof(status);
        WinHttpQueryHeaders(hr, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
                            WINHTTP_HEADER_NAME_BY_INDEX, &status, &len, WINHTTP_NO_HEADER_INDEX);
        out.httpStatus = status;

        std::string raw;
        for (;;) {
            DWORD avail = 0;
            if (!WinHttpQueryDataAvailable(hr, &avail) || avail == 0) break;
            if (raw.size() > 256 * 1024) break;   // 页面不大，防跑飞
            std::string chunk((size_t)avail, '\0');
            DWORD got = 0;
            if (!WinHttpReadData(hr, &chunk[0], avail, &got) || got == 0) break;
            raw.append(chunk.data(), got);
        }

        std::wstring title;
        out.result = (status == 200) ? Classify(GbkToWide(raw), title) : PortalResult::Error;
        wcsncpy_s(out.title, 64, title.c_str(), _TRUNCATE);
    }

    WinHttpCloseHandle(hr);
    WinHttpCloseHandle(hc);
    WinHttpCloseHandle(hs);

    QueryPerformanceCounter(&t1);
    out.elapsedMs = (DWORD)((t1.QuadPart - t0.QuadPart) * 1000 / freq.QuadPart);
    return out;
}

}   // namespace

PortalOutcome PortalSubmit(const std::wstring& serverUrl,
                           const std::wstring& user,
                           const std::wstring& password,
                           bool logoffFirst)
{
    if (logoffFirst) {
        // 在线时防火墙会忽略提交的凭据一律回"用户在线"页，所以先下线才能确认凭据真伪
        Post(serverUrl, "PtButton=Logoff");
    }
    const std::string body = "PtUser=" + UrlEncode(user)
                           + "&PtPwd=" + UrlEncode(password)
                           + "&PtButton=Logon";
    return Post(serverUrl, body);
}

const WCHAR* PortalResultText(PortalResult r)
{
    switch (r) {
    case PortalResult::Success:       return L"认证成功";
    case PortalResult::Online:        return L"该地址已在线";
    case PortalResult::BadCredential: return L"账号或密码错误";
    case PortalResult::Offline:       return L"已下线";
    case PortalResult::Unreachable:   return L"认证服务器不可达";
    default:                          return L"认证失败";
    }
}
