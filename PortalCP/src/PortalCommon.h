// PortalCommon.h - 共享常量、字段定义、设置读写与日志
#pragma once

#include <windows.h>
#include <string>

// PortalCP 凭据提供程序的 CLSID {2F9A5C31-7E4B-4A82-9D16-8C3E5B7A0D41}
static const CLSID CLSID_PortalProvider =
{ 0x2f9a5c31, 0x7e4b, 0x4a82, { 0x9d, 0x16, 0x8c, 0x3e, 0x5b, 0x7a, 0x0d, 0x41 } };

// 磁贴上的 5 个字段，顺序即显示顺序
enum PortalField
{
    FIELD_DOMAIN_USER = 0,   // 域账号
    FIELD_DOMAIN_PASS,       // 域密码
    FIELD_SERVER,            // 认证服务器地址
    FIELD_NET_USER,          // 网络认证账号
    FIELD_NET_PASS,          // 网络认证密码
    FIELD_COUNT
};

// 认证服务器地址的记忆位置：HKLM\SOFTWARE\PortalCP\Server（密码一律不落盘）
std::wstring LoadServerSetting();
void SaveServerSetting(const std::wstring& url);

// 追加一行日志到 %ProgramData%\PortalCP\PortalCP.log（LogonUI 以 SYSTEM 身份运行，可写）
void LogLine(const WCHAR* format, ...);
