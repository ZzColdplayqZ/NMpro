// portal_test.cpp - WinHTTP 最小客户端，复现 H3C 本地 portal 认证请求
// 与 tools/portal_verify_schannel.ps1 同一套 SChannel TLS，用于验证 C++ 侧通路
// 用法: portal_test.exe <服务器URL> <账号> <密码> [--logoff]
#include <windows.h>
#include <winhttp.h>
#include <cstdio>
#include <cctype>
#include <string>

#pragma comment(lib, "winhttp.lib")

static std::string WideToUtf8(const std::wstring& w)
{
    if (w.empty()) return std::string();
    int n = WideCharToMultiByte(CP_UTF8, 0, w.c_str(), (int)w.size(), nullptr, 0, nullptr, nullptr);
    std::string s((size_t)n, '\0');
    WideCharToMultiByte(CP_UTF8, 0, w.c_str(), (int)w.size(), &s[0], n, nullptr, nullptr);
    return s;
}

static std::string GbkToUtf8(const std::string& s)   // portal 页面是 GBK
{
    if (s.empty()) return s;
    int n = MultiByteToWideChar(936, 0, s.c_str(), (int)s.size(), nullptr, 0);
    if (n <= 0) return s;
    std::wstring w((size_t)n, L'\0');
    MultiByteToWideChar(936, 0, s.c_str(), (int)s.size(), &w[0], n);
    return WideToUtf8(w);
}

static std::string UrlEncode(const std::string& s)
{
    static const char* hex = "0123456789ABCDEF";
    std::string o;
    for (unsigned char c : s) {
        if (isalnum(c) || c == '-' || c == '_' || c == '.' || c == '~') { o += (char)c; }
        else { o += '%'; o += hex[c >> 4]; o += hex[c & 0x0F]; }
    }
    return o;
}

static bool ParseUrl(const std::wstring& url, std::wstring& host, INTERNET_PORT& port,
                     std::wstring& path, bool& https, std::wstring& origin)
{
    std::wstring u = url;
    size_t p = 0;
    if (u.compare(0, 8, L"https://") == 0) { https = true;  p = 8; }
    else if (u.compare(0, 7, L"http://") == 0) { https = false; p = 7; }
    else return false;

    size_t slash = u.find(L'/', p);
    std::wstring hostport = (slash == std::wstring::npos) ? u.substr(p) : u.substr(p, slash - p);
    path = (slash == std::wstring::npos) ? L"/" : u.substr(slash);

    size_t colon = hostport.find(L':');
    if (colon == std::wstring::npos) {
        host = hostport;
        port = https ? INTERNET_DEFAULT_HTTPS_PORT : INTERNET_DEFAULT_HTTP_PORT;
    } else {
        host = hostport.substr(0, colon);
        port = (INTERNET_PORT)_wtoi(hostport.c_str() + colon + 1);
    }
    // 实测 H3C 会校验 Origin/Referer：Referer 带尾斜杠，Origin 不带
    origin = u;
    while (!origin.empty() && origin.back() == L'/') origin.pop_back();
    return !host.empty();
}

static const char* Verdict(const std::string& u8)
{
    if (u8.find("恭喜！您已登录成功") != std::string::npos) return "认证成功";
    if (u8.find("您现在处于在线状态") != std::string::npos) return "用户在线";
    if (u8.find("登录失败！请重试")   != std::string::npos) return "上线失败";
    if (u8.find("您已成功下线")       != std::string::npos) return "下线成功";
    return "未知";
}

static std::string ExtractTitle(const std::string& u8)
{
    size_t a = u8.find("<title>");
    if (a == std::string::npos) return "(无 title)";
    size_t b = u8.find("</title>", a);
    if (b == std::string::npos) return "(无 title)";
    return u8.substr(a + 7, b - a - 7);
}

int wmain(int argc, wchar_t** argv)
{
    SetConsoleOutputCP(CP_UTF8);
    setvbuf(stdout, nullptr, _IONBF, 0);

    if (argc < 4) {
        printf("用法: portal_test.exe <服务器URL> <账号> <密码> [--logoff]\n"
               "  例: portal_test.exe https://10.20.0.1/portal/ test01 test01\n");
        return 2;
    }

    const std::wstring url  = argv[1];
    const std::string  user = WideToUtf8(argv[2]);
    const std::string  pass = WideToUtf8(argv[3]);
    const bool doLogoff = (argc > 4 && std::wstring(argv[4]) == L"--logoff");

    std::wstring host, path, origin;
    INTERNET_PORT port = 0;
    bool https = false;
    if (!ParseUrl(url, host, port, path, https, origin)) {
        printf("[错误] URL 解析失败: %s\n", WideToUtf8(url).c_str());
        return 2;
    }
    if (path.empty() || path.back() != L'/') path += L'/';
    path += L"logon.cgi";

    std::string body = doLogoff ? std::string("PtButton=Logoff")
        : ("PtUser=" + UrlEncode(user) + "&PtPwd=" + UrlEncode(pass) + "&PtButton=Logon");

    printf("目标   : %s\n", WideToUtf8(url).c_str());
    printf("接口   : %s\n", WideToUtf8(path).c_str());
    printf("请求体 : %s\n", doLogoff ? body.c_str()
        : ("PtUser=" + user + "&PtPwd=****&PtButton=Logon").c_str());

    HINTERNET hSession = WinHttpOpen(L"PortalCP-Test/0.1", WINHTTP_ACCESS_TYPE_NO_PROXY,
                                     WINHTTP_NO_PROXY_NAME, WINHTTP_NO_PROXY_BYPASS, 0);
    if (!hSession) { printf("[错误] WinHttpOpen: %lu\n", GetLastError()); return 1; }
    WinHttpSetTimeouts(hSession, 5000, 5000, 10000, 15000);

    HINTERNET hConnect = WinHttpConnect(hSession, host.c_str(), port, 0);
    HINTERNET hRequest = hConnect ? WinHttpOpenRequest(hConnect, L"POST", path.c_str(), nullptr,
                                WINHTTP_NO_REFERER, WINHTTP_DEFAULT_ACCEPT_TYPES,
                                https ? WINHTTP_FLAG_SECURE : 0) : nullptr;
    if (!hRequest) {
        printf("[错误] 建连失败: %lu\n", GetLastError());
        if (hConnect) WinHttpCloseHandle(hConnect);
        WinHttpCloseHandle(hSession);
        return 1;
    }

    // 自签证书，必须忽略校验（WinHTTP 侧对应 SChannel 的放宽策略）
    DWORD secFlags = SECURITY_FLAG_IGNORE_UNKNOWN_CA | SECURITY_FLAG_IGNORE_CERT_CN_INVALID
                   | SECURITY_FLAG_IGNORE_CERT_DATE_INVALID | SECURITY_FLAG_IGNORE_CERT_WRONG_USAGE;
    WinHttpSetOption(hRequest, WINHTTP_OPTION_SECURITY_FLAGS, &secFlags, sizeof(secFlags));

    std::wstring headers = L"Content-Type: application/x-www-form-urlencoded\r\n"
                           L"Referer: " + url + L"\r\n"
                           L"Origin: "  + origin;
    WinHttpAddRequestHeaders(hRequest, headers.c_str(), (DWORD)headers.size(), WINHTTP_ADDREQ_FLAG_ADD);

    LARGE_INTEGER freq, t0, t1;
    QueryPerformanceFrequency(&freq);
    QueryPerformanceCounter(&t0);

    BOOL ok = WinHttpSendRequest(hRequest, WINHTTP_NO_ADDITIONAL_HEADERS, 0,
                                 (LPVOID)body.data(), (DWORD)body.size(), (DWORD)body.size(), 0);
    if (ok) ok = WinHttpReceiveResponse(hRequest, nullptr);
    if (!ok) {
        printf("[错误] 请求失败: %lu (12175=证书链错误, 12029=连不上)\n", GetLastError());
        WinHttpCloseHandle(hRequest); WinHttpCloseHandle(hConnect); WinHttpCloseHandle(hSession);
        return 1;
    }
    QueryPerformanceCounter(&t1);
    double ms = (double)(t1.QuadPart - t0.QuadPart) * 1000.0 / (double)freq.QuadPart;

    DWORD status = 0, len = sizeof(status);
    WinHttpQueryHeaders(hRequest, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
                        WINHTTP_HEADER_NAME_BY_INDEX, &status, &len, WINHTTP_NO_HEADER_INDEX);

    std::string raw;
    for (;;) {
        DWORD avail = 0;
        if (!WinHttpQueryDataAvailable(hRequest, &avail) || avail == 0) break;
        std::string chunk((size_t)avail, '\0');
        DWORD read = 0;
        if (!WinHttpReadData(hRequest, &chunk[0], avail, &read) || read == 0) break;
        raw.append(chunk.data(), read);
    }

    WinHttpCloseHandle(hRequest);
    WinHttpCloseHandle(hConnect);
    WinHttpCloseHandle(hSession);

    const std::string text = GbkToUtf8(raw);
    printf("HTTP=%lu  字节=%zu  耗时=%.0fms\n", status, raw.size(), ms);
    printf("页面   : %s\n", ExtractTitle(text).c_str());
    const char* v = Verdict(text);
    printf("判定   : %s\n", v);
    return ((std::string(v) == "认证成功" || std::string(v) == "用户在线") ? 0 : 1);
}
