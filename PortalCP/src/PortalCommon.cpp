// PortalCommon.cpp
#include "PortalCommon.h"
#include <cstdarg>

static const WCHAR kRegPath[] = L"SOFTWARE\\PortalCP";

std::wstring LoadServerSetting()
{
    WCHAR buf[512] = L"";
    DWORD cb = sizeof(buf) - sizeof(WCHAR);
    HKEY key = nullptr;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, kRegPath, 0, KEY_READ, &key) == ERROR_SUCCESS) {
        RegQueryValueExW(key, L"Server", nullptr, nullptr, (LPBYTE)buf, &cb);
        RegCloseKey(key);
    }
    buf[511] = L'\0';
    return std::wstring(buf);
}

void SaveServerSetting(const std::wstring& url)
{
    HKEY key = nullptr;
    if (RegCreateKeyExW(HKEY_LOCAL_MACHINE, kRegPath, 0, nullptr,
                        REG_OPTION_NON_VOLATILE, KEY_SET_VALUE, nullptr, &key, nullptr) != ERROR_SUCCESS) {
        return;
    }
    RegSetValueExW(key, L"Server", 0, REG_SZ, (const BYTE*)url.c_str(),
                   (DWORD)((url.size() + 1) * sizeof(WCHAR)));
    RegCloseKey(key);
}

void LogLine(const WCHAR* format, ...)
{
    WCHAR text[900];
    va_list args;
    va_start(args, format);
    _vsnwprintf_s(text, _TRUNCATE, format, args);
    va_end(args);

    WCHAR dir[MAX_PATH] = L"";
    if (GetEnvironmentVariableW(L"ProgramData", dir, MAX_PATH) == 0) {
        wcscpy_s(dir, L"C:\\ProgramData");
    }
    wcscat_s(dir, L"\\PortalCP");
    CreateDirectoryW(dir, nullptr);

    std::wstring file = std::wstring(dir) + L"\\PortalCP.log";
    HANDLE h = CreateFileW(file.c_str(), FILE_APPEND_DATA, FILE_SHARE_READ, nullptr,
                           OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) return;

    const DWORD size = GetFileSize(h, nullptr);
    if (size > 1024 * 1024) {
        // 无限增长就重建
        SetFilePointer(h, 0, nullptr, FILE_BEGIN);
        SetEndOfFile(h);
    } else if (size == 0) {
        // 新文件先写 BOM，否则记事本/PowerShell 会把 UTF-16 当乱码
        const WCHAR bom = 0xFEFF;
        DWORD written = 0;
        WriteFile(h, &bom, sizeof(bom), &written, nullptr);
    }

    SYSTEMTIME st;
    GetLocalTime(&st);
    WCHAR line[1024];
    int n = swprintf_s(line, L"%04d-%02d-%02d %02d:%02d:%02d  %s\r\n",
                       st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute, st.wSecond, text);
    if (n > 0) {
        DWORD written = 0;
        WriteFile(h, line, (DWORD)n * sizeof(WCHAR), &written, nullptr);
    }
    CloseHandle(h);
}
