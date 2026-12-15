// PortalCredential.cpp - 登录界面上的一块磁贴（5 个字段）
#include "PortalCP.h"
#include "PortalAuth.h"

#include <ntsecapi.h>
#include <wincred.h>
#include <lm.h>
#include <cstring>

#pragma comment(lib, "secur32.lib")
#pragma comment(lib, "netapi32.lib")

// 字段元数据：提供程序要交给系统，磁贴自己也要用
// 加 extern 才有外部链接，否则 C++ 里 const 全局默认是内部的
extern const CREDENTIAL_PROVIDER_FIELD_DESCRIPTOR g_fields[FIELD_COUNT] = {
    { FIELD_DOMAIN_USER, CPFT_EDIT_TEXT,     const_cast<LPWSTR>(L"域账号"),         {} },
    { FIELD_DOMAIN_PASS, CPFT_PASSWORD_TEXT, const_cast<LPWSTR>(L"域密码"),         {} },
    { FIELD_SERVER,      CPFT_EDIT_TEXT,     const_cast<LPWSTR>(L"认证服务器地址"),  {} },
    { FIELD_NET_USER,    CPFT_EDIT_TEXT,     const_cast<LPWSTR>(L"网络认证账号"),    {} },
    { FIELD_NET_PASS,    CPFT_PASSWORD_TEXT, const_cast<LPWSTR>(L"网络认证密码"),    {} },
};

namespace {

LPWSTR CoStrDup(const WCHAR* s)
{
    if (!s) s = L"";
    const size_t cb = (wcslen(s) + 1) * sizeof(WCHAR);
    LPWSTR p = (LPWSTR)CoTaskMemAlloc(cb);
    if (p) memcpy(p, s, cb);
    return p;
}

// 裸账号要补的前缀：机器加域了用域名，没加域用本机名。
// 直接提交裸账号会让 CredPack 生成 LogonDomainName 为空的凭据块，LSA 不认。
std::wstring LocalOrDomainName()
{
    LPWSTR joined = nullptr;
    NETSETUP_JOIN_STATUS status = NetSetupUnknownStatus;
    if (NetGetJoinInformation(nullptr, &joined, &status) == NERR_Success) {
        std::wstring name = joined ? joined : L"";
        NetApiBufferFree(joined);
        if (status == NetSetupDomainName && !name.empty()) return name;
    }

    WCHAR computer[MAX_COMPUTERNAME_LENGTH + 1] = {};
    DWORD cch = MAX_COMPUTERNAME_LENGTH + 1;
    if (GetComputerNameW(computer, &cch)) return computer;
    return L"";
}

// Windows 需要序列化凭据所属的认证包（Negotiate）
HRESULT NegotiatePackageId(ULONG* id)
{
    HANDLE lsa = nullptr;
    if (LsaConnectUntrusted(&lsa) != 0) return E_FAIL;
    char name[] = "Negotiate";
    LSA_STRING ls = { (USHORT)(sizeof(name) - 1), (USHORT)sizeof(name), name };
    const NTSTATUS st = LsaLookupAuthenticationPackage(lsa, &ls, id);
    LsaDeregisterLogonProcess(lsa);
    return (st == 0) ? S_OK : E_FAIL;
}

}   // namespace

CPortalCredential::CPortalCredential() : _ref(1) {}

CPortalCredential::~CPortalCredential()
{
    for (int i = 0; i < FIELD_COUNT; ++i) {
        if (_fields[i]) { CoTaskMemFree(_fields[i]); _fields[i] = nullptr; }
    }
}

STDMETHODIMP CPortalCredential::QueryInterface(REFIID riid, void** ppv)
{
    if (!ppv) return E_POINTER;
    *ppv = nullptr;
    if (riid == __uuidof(IUnknown) || riid == __uuidof(ICredentialProviderCredential)) {
        *ppv = static_cast<ICredentialProviderCredential*>(this);
    } else if (riid == __uuidof(ICredentialProviderCredential2)) {
        *ppv = static_cast<ICredentialProviderCredential2*>(this);
    }
    if (!*ppv) return E_NOINTERFACE;
    AddRef();
    return S_OK;
}

STDMETHODIMP_(ULONG) CPortalCredential::AddRef() { return (ULONG)InterlockedIncrement(&_ref); }

STDMETHODIMP_(ULONG) CPortalCredential::Release()
{
    const LONG n = InterlockedDecrement(&_ref);
    if (n == 0) delete this;
    return (ULONG)n;
}

STDMETHODIMP CPortalCredential::Advise(ICredentialProviderCredentialEvents* pcpce)
{
    _events = pcpce;   // 生命周期由系统保证，不 AddRef
    return S_OK;
}

STDMETHODIMP CPortalCredential::UnAdvise()
{
    _events = nullptr;
    return S_OK;
}

// 不做自动登录：必须等用户按下箭头，我们才有机会先做 portal 认证
STDMETHODIMP CPortalCredential::SetSelected(BOOL* pbAutoLogon)
{
    if (pbAutoLogon) *pbAutoLogon = FALSE;
    return S_OK;
}

STDMETHODIMP CPortalCredential::SetDeselected() { return S_OK; }

STDMETHODIMP CPortalCredential::GetFieldState(DWORD dwFieldID,
                                              CREDENTIAL_PROVIDER_FIELD_STATE* pcpfs,
                                              CREDENTIAL_PROVIDER_FIELD_INTERACTIVE_STATE* pcpfis)
{
    if (dwFieldID >= FIELD_COUNT || !pcpfs || !pcpfis) return E_INVALIDARG;
    *pcpfis = CPFIS_NONE;

    // 系统给出了用户名，就以此判断"这块磁贴属于谁"——比场景标记可靠。
    // 没给出时绝不能锁死这个框：只读 + 空值 = 既进不去也填不了，门就被我们锁死了。
    const bool userPrefilled =
        _fields[FIELD_DOMAIN_USER] && _fields[FIELD_DOMAIN_USER][0] != L'\0';

    if (dwFieldID == FIELD_DOMAIN_USER) {
        *pcpfs = CPFS_DISPLAY_IN_BOTH;             // 未选中的缩略磁贴上显示账号
        // 预填之后**不再锁死**：本机的"其他用户"入口不一定出现，只读就等于
        // 再也登不了别的域账号。给 CPFIS_NONE 而不是 CPFIS_FOCUSED，光标依旧
        // 直接落在密码框上，想换账号的人自己点一下这个框即可，两边都不耽误。
        *pcpfis = userPrefilled ? CPFIS_NONE : CPFIS_FOCUSED;
    } else if (dwFieldID == FIELD_DOMAIN_PASS) {
        *pcpfs = CPFS_DISPLAY_IN_SELECTED_TILE;
        if (userPrefilled) *pcpfis = CPFIS_FOCUSED;   // 账号已预填，焦点直接落到密码上
    } else {
        *pcpfs = CPFS_DISPLAY_IN_SELECTED_TILE;
    }
    return S_OK;
}

STDMETHODIMP CPortalCredential::GetStringValue(DWORD dwFieldID, LPWSTR* ppwsz)
{
    if (!ppwsz || dwFieldID >= FIELD_COUNT) return E_INVALIDARG;
    *ppwsz = CoStrDup(_fields[dwFieldID]);
    return *ppwsz ? S_OK : E_OUTOFMEMORY;
}

STDMETHODIMP CPortalCredential::SetStringValue(DWORD dwFieldID, LPCWSTR pwz)
{
    if (dwFieldID >= FIELD_COUNT) return E_INVALIDARG;
    if (_fields[dwFieldID]) CoTaskMemFree(_fields[dwFieldID]);
    _fields[dwFieldID] = CoStrDup(pwz);
    if (!_fields[dwFieldID]) return E_OUTOFMEMORY;
    // 认证服务器地址由用户填写并记忆；两个密码字段绝不落盘
    if (dwFieldID == FIELD_SERVER && pwz && *pwz) SaveServerSetting(pwz);
    return S_OK;
}

// 提交箭头跟在最后一个字段右边
STDMETHODIMP CPortalCredential::GetSubmitButtonValue(DWORD dwFieldID, DWORD* pdwAdjacentTo)
{
    if (!pdwAdjacentTo || dwFieldID >= FIELD_COUNT) return E_INVALIDARG;
    *pdwAdjacentTo = FIELD_NET_PASS;
    return S_OK;
}

// 本磁贴不使用这些控件类型
STDMETHODIMP CPortalCredential::GetBitmapValue(DWORD, HBITMAP*) { return E_NOTIMPL; }
STDMETHODIMP CPortalCredential::GetCheckboxValue(DWORD, BOOL*, LPWSTR*) { return E_NOTIMPL; }
STDMETHODIMP CPortalCredential::GetComboBoxValueCount(DWORD, DWORD*, DWORD*) { return E_NOTIMPL; }
STDMETHODIMP CPortalCredential::GetComboBoxValueAt(DWORD, DWORD, LPWSTR*) { return E_NOTIMPL; }
STDMETHODIMP CPortalCredential::SetCheckboxValue(DWORD, BOOL) { return E_NOTIMPL; }
STDMETHODIMP CPortalCredential::SetComboBoxSelectedValue(DWORD, DWORD) { return E_NOTIMPL; }
STDMETHODIMP CPortalCredential::CommandLinkClicked(DWORD) { return E_NOTIMPL; }

void CPortalCredential::SetContext(bool unlock, const std::wstring& defaultUser,
                                   const std::wstring& userSid, const LUID& luid)
{
    _unlock = unlock;
    _luid = luid;
    _userSid = userSid;
    SetStringValue(FIELD_SERVER, LoadServerSetting().c_str());
    // 系统给了用户名就预填，不再看 _unlock：锁屏那块界面上 Windows 传来的场景
    // 未必是 CPUS_UNLOCK_WORKSTATION（本机实测给的是登录场景），
    // 只按场景判断会让框一直空着，用户又得手填账号。
    if (!defaultUser.empty()) SetStringValue(FIELD_DOMAIN_USER, defaultUser.c_str());
}

// 系统告诉我们这是谁（SetUserArray 给了 SID）就认领，否则留空。
// 不要用 _unlock 判断：本机在锁屏界面上 Windows 传的始终是 CPUS_LOGON，
// 那样这里永远返回空 → 磁贴被归到"其他用户" → 左下角没有用户头像。
// 登录场景若系统没给用户，_userSid 为空，自然还是"其他用户"磁贴，可自由填 域名\账号。
STDMETHODIMP CPortalCredential::GetUserSid(LPWSTR* ppwszSid)
{
    if (!ppwszSid) return E_INVALIDARG;
    *ppwszSid = nullptr;
    if (_userSid.empty()) return S_OK;

    const size_t cb = (_userSid.size() + 1) * sizeof(WCHAR);
    LPWSTR sid = (LPWSTR)CoTaskMemAlloc(cb);   // 由调用方 CoTaskMemFree 释放
    if (!sid) return E_OUTOFMEMORY;
    memcpy(sid, _userSid.c_str(), cb);
    *ppwszSid = sid;
    return S_OK;
}

STDMETHODIMP CPortalCredential::GetSerialization(CREDENTIAL_PROVIDER_GET_SERIALIZATION_RESPONSE* pcpgsr,
                                                 CREDENTIAL_PROVIDER_CREDENTIAL_SERIALIZATION* pcpcs,
                                                 LPWSTR* ppwszOptionalStatusText,
                                                 CREDENTIAL_PROVIDER_STATUS_ICON* pcpsiOptionalStatusIcon)
{
    if (!pcpgsr || !pcpcs) return E_POINTER;
    *pcpgsr = CPGSR_NO_CREDENTIAL_NOT_FINISHED;
    ZeroMemory(pcpcs, sizeof(*pcpcs));
    if (ppwszOptionalStatusText) *ppwszOptionalStatusText = nullptr;
    if (pcpsiOptionalStatusIcon) *pcpsiOptionalStatusIcon = CPSI_NONE;

    const std::wstring domainUser = _fields[FIELD_DOMAIN_USER] ? _fields[FIELD_DOMAIN_USER] : L"";
    const std::wstring domainPass = _fields[FIELD_DOMAIN_PASS] ? _fields[FIELD_DOMAIN_PASS] : L"";
    const std::wstring server     = _fields[FIELD_SERVER]      ? _fields[FIELD_SERVER]      : L"";
    std::wstring netUser          = _fields[FIELD_NET_USER]    ? _fields[FIELD_NET_USER]    : L"";
    const std::wstring netPass    = _fields[FIELD_NET_PASS]    ? _fields[FIELD_NET_PASS]    : L"";

    if (domainUser.empty()) {
        if (ppwszOptionalStatusText) *ppwszOptionalStatusText = CoStrDup(L"请填写域账号");
        if (pcpsiOptionalStatusIcon) *pcpsiOptionalStatusIcon = CPSI_ERROR;
        return S_OK;   // 停在磁贴上，不提交
    }

    // ---- 网络认证：一律同步做掉，但无论成败都不阻塞 Windows 登录 ----
    if (server.empty()) {
        LogLine(L"跳过网络认证：未填认证服务器地址");
    } else {
        if (netUser.empty()) netUser = domainUser;   // 没单独填就沿用域账号
        if (netUser.empty() || netPass.empty()) {
            LogLine(L"跳过网络认证：地址=%s 但账号或密码为空", server.c_str());
        } else {
            const PortalOutcome r = PortalSubmit(server, netUser, netPass, false);
            LogLine(L"网络认证：地址=%s 账号=%s 结果=%s HTTP=%lu 耗时=%lums 页面=%s",
                    server.c_str(), netUser.c_str(), PortalResultText(r.result),
                    r.httpStatus, r.elapsedMs, r.title);
        }
    }

    // ---- 打包域凭据交给 Windows ----
    ULONG authPackage = 0;
    if (FAILED(NegotiatePackageId(&authPackage))) {
        LogLine(L"失败：取不到 Negotiate 认证包");
        return E_FAIL;
    }

    // 只填了裸账号就补前缀；用户自己写了 域\账号 或 UPN 时原样提交
    std::wstring packUser = domainUser;
    if (packUser.find(L'\\') == std::wstring::npos && packUser.find(L'@') == std::wstring::npos) {
        const std::wstring target = LocalOrDomainName();
        if (!target.empty()) packUser = target + L"\\" + packUser;
    }

    LogLine(L"提交 Windows 凭据：场景=%s 填写账号=「%s」提交账号=「%s」密码字符数=%u",
            _unlock ? L"解锁" : L"登录", domainUser.c_str(), packUser.c_str(),
            (unsigned)domainPass.size());

    const WCHAR* user = packUser.c_str();
    const WCHAR* pass = domainPass.c_str();
    DWORD cb = 0;
    CredPackAuthenticationBufferW(CRED_PACK_PROTECTED_CREDENTIALS,
                                  const_cast<LPWSTR>(user), const_cast<LPWSTR>(pass), nullptr, &cb);
    if (cb == 0) {
        LogLine(L"失败：CredPackAuthenticationBuffer 取长度失败 %lu", GetLastError());
        return E_FAIL;
    }

    const DWORD extra = _unlock ? sizeof(LUID) : 0;   // 解锁要 KERB_INTERACTIVE_UNLOCK_LOGON（末尾多一个 LUID）
    BYTE* buf = (BYTE*)CoTaskMemAlloc(cb + extra);
    if (!buf) return E_OUTOFMEMORY;

    DWORD cbActual = cb;
    if (!CredPackAuthenticationBufferW(CRED_PACK_PROTECTED_CREDENTIALS,
                                       const_cast<LPWSTR>(user), const_cast<LPWSTR>(pass), buf, &cbActual)) {
        LogLine(L"失败：CredPackAuthenticationBuffer %lu", GetLastError());
        CoTaskMemFree(buf);
        return E_FAIL;
    }
    if (_unlock) {
        reinterpret_cast<KERB_INTERACTIVE_UNLOCK_LOGON*>(buf)->LogonId = _luid;
    }

    pcpcs->ulAuthenticationPackage = authPackage;
    pcpcs->clsidCredentialProvider = CLSID_PortalProvider;
    pcpcs->rgbSerialization = buf;
    pcpcs->cbSerialization = cbActual + extra;
    *pcpgsr = CPGSR_RETURN_CREDENTIAL_FINISHED;
    return S_OK;
}

STDMETHODIMP CPortalCredential::ReportResult(NTSTATUS ntsStatus, NTSTATUS ntsSubstatus,
                                             LPWSTR* ppwszOptionalStatusText,
                                             CREDENTIAL_PROVIDER_STATUS_ICON* pcpsiOptionalStatusIcon)
{
    if (ppwszOptionalStatusText) *ppwszOptionalStatusText = nullptr;
    if (pcpsiOptionalStatusIcon) *pcpsiOptionalStatusIcon = CPSI_NONE;
    // 把系统返回的状态码翻成人话，省得每次都要回头查
    const WCHAR* hint = L"";
    switch ((unsigned)ntsStatus) {
    case 0xC0000064u: hint = L"（账号不存在）"; break;
    case 0xC000006Au: hint = L"（密码不正确）"; break;
    case 0xC000006Du: hint = L"（用户名或密码不正确）"; break;
    case 0xC0000071u: hint = L"（密码已过期）"; break;
    case 0xC0000072u: hint = L"（账号已被禁用）"; break;
    case 0xC000015Bu: hint = L"（登录时段受限）"; break;
    case 0xC0000193u: hint = L"（账号已过期）"; break;
    case 0xC0000234u: hint = L"（账号已被锁定）"; break;
    default: break;
    }
    LogLine(L"Windows 登录结果：0x%08X / 0x%08X %s", (unsigned)ntsStatus, (unsigned)ntsSubstatus, hint);
    return S_OK;
}
