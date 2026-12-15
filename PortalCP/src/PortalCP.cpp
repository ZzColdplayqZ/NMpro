// PortalCP.cpp - 类工厂、DLL 入口与自注册
#include "PortalCP.h"
#include <new>
#include <string>

LONG g_refCount = 0;        // 进程内未释放的对象数，供 DllCanUnloadNow 判断
static HINSTANCE g_instance = nullptr;
static const WCHAR kClsidText[] = L"{2F9A5C31-7E4B-4A82-9D16-8C3E5B7A0D41}";

namespace {

class CClassFactory : public IClassFactory
{
public:
    CClassFactory() : _ref(1) { InterlockedIncrement(&g_refCount); }

    STDMETHODIMP QueryInterface(REFIID riid, void** ppv) override
    {
        if (!ppv) return E_POINTER;
        *ppv = nullptr;
        if (riid == __uuidof(IUnknown) || riid == __uuidof(IClassFactory)) {
            *ppv = static_cast<IClassFactory*>(this);
            AddRef();
            return S_OK;
        }
        return E_NOINTERFACE;
    }
    STDMETHODIMP_(ULONG) AddRef() override { return (ULONG)InterlockedIncrement(&_ref); }
    STDMETHODIMP_(ULONG) Release() override
    {
        const LONG n = InterlockedDecrement(&_ref);
        if (n == 0) delete this;
        return (ULONG)n;
    }
    STDMETHODIMP CreateInstance(IUnknown* outer, REFIID riid, void** ppv) override
    {
        if (ppv) *ppv = nullptr;
        if (outer) return CLASS_E_NOAGGREGATION;   // 不支持聚合

        CPortalProvider* p = new (std::nothrow) CPortalProvider();
        if (!p) return E_OUTOFMEMORY;
        const HRESULT hr = p->QueryInterface(riid, ppv);
        p->Release();
        return hr;
    }
    STDMETHODIMP LockServer(BOOL lock) override
    {
        if (lock) InterlockedIncrement(&g_refCount);
        else InterlockedDecrement(&g_refCount);
        return S_OK;
    }

private:
    ~CClassFactory() { InterlockedDecrement(&g_refCount); }
    LONG _ref;
};

HRESULT WriteValue(const std::wstring& subKey, const WCHAR* name, const WCHAR* value)
{
    HKEY key = nullptr;
    if (RegCreateKeyExW(HKEY_LOCAL_MACHINE, subKey.c_str(), 0, nullptr,
                        REG_OPTION_NON_VOLATILE, KEY_SET_VALUE, nullptr, &key, nullptr) != ERROR_SUCCESS) {
        return E_ACCESSDENIED;
    }
    const DWORD cb = (DWORD)((wcslen(value) + 1) * sizeof(WCHAR));
    const LONG rc = RegSetValueExW(key, name, 0, REG_SZ, (const BYTE*)value, cb);
    RegCloseKey(key);
    return (rc == ERROR_SUCCESS) ? S_OK : E_FAIL;
}

std::wstring ClsidKey()          { return std::wstring(L"SOFTWARE\\Classes\\CLSID\\") + kClsidText; }
std::wstring CredentialProviderKey()
{
    return std::wstring(L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Authentication\\"
                        L"Credential Providers\\") + kClsidText;
}

}   // namespace

BOOL WINAPI DllMain(HINSTANCE instance, DWORD reason, LPVOID)
{
    if (reason == DLL_PROCESS_ATTACH) {
        g_instance = instance;
        DisableThreadLibraryCalls(instance);
    }
    return TRUE;
}

STDAPI DllGetClassObject(REFCLSID rclsid, REFIID riid, void** ppv)
{
    if (!ppv) return E_POINTER;
    *ppv = nullptr;
    if (rclsid != CLSID_PortalProvider) return CLASS_E_CLASSNOTAVAILABLE;

    CClassFactory* factory = new (std::nothrow) CClassFactory();
    if (!factory) return E_OUTOFMEMORY;
    const HRESULT hr = factory->QueryInterface(riid, ppv);
    factory->Release();
    return hr;
}

STDAPI DllCanUnloadNow()
{
    return (g_refCount == 0) ? S_OK : S_FALSE;
}

// regsvr32 /s PortalCP.dll  即可完成注册，无需额外的 .reg 文件
STDAPI DllRegisterServer()
{
    WCHAR path[MAX_PATH] = L"";
    if (!GetModuleFileNameW(g_instance, path, MAX_PATH)) return E_FAIL;

    const std::wstring clsid = ClsidKey();
    HRESULT hr = WriteValue(clsid, nullptr, L"PortalCP");
    if (SUCCEEDED(hr)) hr = WriteValue(clsid + L"\\InprocServer32", nullptr, path);
    if (SUCCEEDED(hr)) hr = WriteValue(clsid + L"\\InprocServer32", L"ThreadingModel", L"Apartment");
    if (SUCCEEDED(hr)) hr = WriteValue(CredentialProviderKey(), nullptr, L"PortalCP");
    if (FAILED(hr)) {
        LogLine(L"注册失败：请用管理员身份运行 regsvr32");
    } else {
        LogLine(L"已注册：%s", path);
    }
    return hr;
}

STDAPI DllUnregisterServer()
{
    RegDeleteTreeW(HKEY_LOCAL_MACHINE, ClsidKey().c_str());
    RegDeleteTreeW(HKEY_LOCAL_MACHINE, CredentialProviderKey().c_str());
    LogLine(L"已注销");
    return S_OK;
}
