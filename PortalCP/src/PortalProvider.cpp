// PortalProvider.cpp - 凭据提供程序：负责把一块磁贴交给登录界面
#include "PortalCP.h"

#include <ntsecapi.h>
#include <propkey.h>
#include <sddl.h>
#include <new>

#pragma comment(lib, "secur32.lib")

// 字段元数据定义在 PortalCredential.cpp
extern const CREDENTIAL_PROVIDER_FIELD_DESCRIPTOR g_fields[FIELD_COUNT];
// DllCanUnloadNow 用的进程级对象计数，定义在 PortalCP.cpp
extern LONG g_refCount;

namespace {

LPWSTR CoStrDup(const WCHAR* s)
{
    if (!s) s = L"";
    const size_t cb = (wcslen(s) + 1) * sizeof(WCHAR);
    LPWSTR p = (LPWSTR)CoTaskMemAlloc(cb);
    if (p) memcpy(p, s, cb);
    return p;
}

// 解锁场景要把 KERB_INTERACTIVE_UNLOCK_LOGON 里的 LogonId 填对：
// 按 SID 在当前登录会话里找对应的 LUID
LUID FindLogonLuid(PSID sid)
{
    LUID result = {};
    if (!sid) return result;

    PLUID sessions = nullptr;
    ULONG count = 0;
    if (LsaEnumerateLogonSessions(&count, &sessions) != 0) return result;

    for (ULONG i = 0; i < count; ++i) {
        PSECURITY_LOGON_SESSION_DATA data = nullptr;
        if (LsaGetLogonSessionData(&sessions[i], &data) != 0) continue;
        const bool hit = (data->Sid != nullptr) && EqualSid(data->Sid, sid);
        if (hit) result = data->LogonId;
        LsaFreeReturnBuffer(data);
        if (hit) break;
    }
    LsaFreeReturnBuffer(sessions);
    return result;
}

}   // namespace

CPortalProvider::CPortalProvider() : _ref(1)
{
    InterlockedIncrement(&g_refCount);
}

CPortalProvider::~CPortalProvider()
{
    if (_credential) _credential->Release();
    InterlockedDecrement(&g_refCount);
}

STDMETHODIMP CPortalProvider::QueryInterface(REFIID riid, void** ppv)
{
    if (!ppv) return E_POINTER;
    *ppv = nullptr;
    if (riid == __uuidof(IUnknown) || riid == __uuidof(ICredentialProvider)) {
        *ppv = static_cast<ICredentialProvider*>(this);
    } else if (riid == __uuidof(ICredentialProviderSetUserArray)) {
        *ppv = static_cast<ICredentialProviderSetUserArray*>(this);
    }
    if (!*ppv) return E_NOINTERFACE;
    AddRef();
    return S_OK;
}

STDMETHODIMP_(ULONG) CPortalProvider::AddRef() { return (ULONG)InterlockedIncrement(&_ref); }

STDMETHODIMP_(ULONG) CPortalProvider::Release()
{
    const LONG n = InterlockedDecrement(&_ref);
    if (n == 0) delete this;
    return (ULONG)n;
}

STDMETHODIMP CPortalProvider::SetUsageScenario(CREDENTIAL_PROVIDER_USAGE_SCENARIO cpus, DWORD)
{
    // 只做登录和解锁；改密码/凭据 UI 等场景不参与
    if (cpus != CPUS_LOGON && cpus != CPUS_UNLOCK_WORKSTATION) return E_NOTIMPL;

    // 平时不记这一笔。唯独解锁场景在本机从未被系统触发过（一直传 CPUS_LOGON），
    // 一旦真的出现，说明走到了 GetSerialization 里那条未实测的 LUID 分支，值得留痕。
    if (cpus == CPUS_UNLOCK_WORKSTATION)
        LogLine(L"场景：解锁（走带 LUID 的分支，此前未实测）");
    _cpus = cpus;
    if (_credential) { _credential->Release(); _credential = nullptr; }
    _credential = new (std::nothrow) CPortalCredential();
    return _credential ? S_OK : E_OUTOFMEMORY;
}

STDMETHODIMP CPortalProvider::SetSerialization(const CREDENTIAL_PROVIDER_CREDENTIAL_SERIALIZATION*)
{
    return E_NOTIMPL;   // 不接受预填凭据
}

STDMETHODIMP CPortalProvider::Advise(ICredentialProviderEvents*, UINT_PTR) { return S_OK; }
STDMETHODIMP CPortalProvider::UnAdvise() { return S_OK; }

STDMETHODIMP CPortalProvider::GetFieldDescriptorCount(DWORD* pdwCount)
{
    if (!pdwCount) return E_POINTER;
    *pdwCount = FIELD_COUNT;
    return S_OK;
}

STDMETHODIMP CPortalProvider::GetFieldDescriptorAt(DWORD dwIndex, CREDENTIAL_PROVIDER_FIELD_DESCRIPTOR** ppcpfd)
{
    if (!ppcpfd || dwIndex >= FIELD_COUNT) return E_INVALIDARG;
    *ppcpfd = (CREDENTIAL_PROVIDER_FIELD_DESCRIPTOR*)CoTaskMemAlloc(sizeof(CREDENTIAL_PROVIDER_FIELD_DESCRIPTOR));
    if (!*ppcpfd) return E_OUTOFMEMORY;

    **ppcpfd = g_fields[dwIndex];
    (*ppcpfd)->pszLabel = CoStrDup(g_fields[dwIndex].pszLabel);
    if (!(*ppcpfd)->pszLabel) {
        CoTaskMemFree(*ppcpfd);
        *ppcpfd = nullptr;
        return E_OUTOFMEMORY;
    }
    return S_OK;
}

STDMETHODIMP CPortalProvider::GetCredentialCount(DWORD* pdwCount, DWORD* pdwDefault, BOOL* pbAutoLogonWithDefault)
{
    if (!pdwCount || !pdwDefault || !pbAutoLogonWithDefault) return E_POINTER;
    *pdwCount = _credential ? 1 : 0;
    *pdwDefault = _credential ? 0 : CREDENTIAL_PROVIDER_NO_DEFAULT;
    *pbAutoLogonWithDefault = FALSE;
    return S_OK;
}

STDMETHODIMP CPortalProvider::GetCredentialAt(DWORD dwIndex, ICredentialProviderCredential** ppcpc)
{
    if (!ppcpc || dwIndex != 0 || !_credential) return E_INVALIDARG;
    *ppcpc = nullptr;

    // 用户数组可能在 SetUsageScenario 之后才给到，所以到这里才最终定上下文
    if (_cpus != CPUS_INVALID) {
        // 正常情况系统会给出当前用户名用于只读预填；给不出来时记一笔，
        // 这样以后看到"域账号框是空的"能直接对上是哪一侧的原因。
        if (_defaultUser.empty()) LogLine(L"系统未给出用户名，域账号框需手填");
        _credential->SetContext(_cpus == CPUS_UNLOCK_WORKSTATION, _defaultUser, _userSid, _luid);
        _cpus = CPUS_INVALID;   // 只填一次，避免覆盖用户已经输入的内容
    }

    _credential->AddRef();
    *ppcpc = _credential;
    return S_OK;
}

STDMETHODIMP CPortalProvider::SetUserArray(ICredentialProviderUserArray* users)
{
    // 每次下发都先整体清空：系统给不出用户时（"其他用户"那一屏、切换用户），
    // 必须把上一轮的 SID / 用户名丢掉，否则磁贴会继续认领上一个用户——
    // 于是它归到那个用户名下，"其他用户"屏就永远看不到我们这块磁贴。
    _defaultUser.clear();
    _userSid.clear();
    _luid = LUID{};

    if (!users) return E_INVALIDARG;

    DWORD count = 0;
    if (FAILED(users->GetCount(&count)) || count == 0) return S_OK;   // 登录场景可能没有用户

    ICredentialProviderUser* user = nullptr;
    if (FAILED(users->GetAt(0, &user)) || !user) return S_OK;

    LPWSTR name = nullptr;
    if (SUCCEEDED(user->GetStringValue(PKEY_Identity_QualifiedUserName, &name)) && name) {
        _defaultUser = name;
        CoTaskMemFree(name);
    }

    LPWSTR sidText = nullptr;
    if (SUCCEEDED(user->GetSid(&sidText)) && sidText) {
        _userSid = sidText;   // 留着下发给磁贴：解锁时靠它认领当前用户
        PSID sid = nullptr;
        if (ConvertStringSidToSidW(sidText, &sid)) {
            _luid = FindLogonLuid(sid);
            LocalFree(sid);
        }
        CoTaskMemFree(sidText);
    }

    user->Release();
    return S_OK;
}
