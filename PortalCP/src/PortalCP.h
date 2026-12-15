// PortalCP.h - 凭据提供程序与单个凭据的类声明
#pragma once

#include <windows.h>
#include <credentialprovider.h>
#include <string>
#include "PortalCommon.h"

// 单个凭据 = 登录界面上的一块磁贴，5 个字段
class CPortalCredential : public ICredentialProviderCredential2
{
public:
    CPortalCredential();

    // IUnknown
    STDMETHOD(QueryInterface)(REFIID riid, void** ppv) override;
    STDMETHOD_(ULONG, AddRef)() override;
    STDMETHOD_(ULONG, Release)() override;

    // ICredentialProviderCredential
    STDMETHOD(Advise)(ICredentialProviderCredentialEvents* pcpce) override;
    STDMETHOD(UnAdvise)() override;
    STDMETHOD(SetSelected)(BOOL* pbAutoLogon) override;
    STDMETHOD(SetDeselected)() override;
    STDMETHOD(GetFieldState)(DWORD dwFieldID, CREDENTIAL_PROVIDER_FIELD_STATE* pcpfs,
                             CREDENTIAL_PROVIDER_FIELD_INTERACTIVE_STATE* pcpfis) override;
    STDMETHOD(GetStringValue)(DWORD dwFieldID, LPWSTR* ppwsz) override;
    STDMETHOD(GetBitmapValue)(DWORD dwFieldID, HBITMAP* phbmp) override;
    STDMETHOD(GetCheckboxValue)(DWORD dwFieldID, BOOL* pbChecked, LPWSTR* ppwszLabel) override;
    STDMETHOD(GetSubmitButtonValue)(DWORD dwFieldID, DWORD* pdwAdjacentTo) override;
    STDMETHOD(GetComboBoxValueCount)(DWORD dwFieldID, DWORD* pcItems, DWORD* pdwSelectedItem) override;
    STDMETHOD(GetComboBoxValueAt)(DWORD dwFieldID, DWORD dwItem, LPWSTR* ppwszItem) override;
    STDMETHOD(SetStringValue)(DWORD dwFieldID, LPCWSTR pwz) override;
    STDMETHOD(SetCheckboxValue)(DWORD dwFieldID, BOOL bChecked) override;
    STDMETHOD(SetComboBoxSelectedValue)(DWORD dwFieldID, DWORD dwSelectedItem) override;
    STDMETHOD(CommandLinkClicked)(DWORD dwFieldID) override;
    STDMETHOD(GetSerialization)(CREDENTIAL_PROVIDER_GET_SERIALIZATION_RESPONSE* pcpgsr,
                               CREDENTIAL_PROVIDER_CREDENTIAL_SERIALIZATION* pcpcs,
                               LPWSTR* ppwszOptionalStatusText,
                               CREDENTIAL_PROVIDER_STATUS_ICON* pcpsiOptionalStatusIcon) override;
    STDMETHOD(ReportResult)(NTSTATUS ntsStatus, NTSTATUS ntsSubstatus,
                            LPWSTR* ppwszOptionalStatusText,
                            CREDENTIAL_PROVIDER_STATUS_ICON* pcpsiOptionalStatusIcon) override;

    // ICredentialProviderCredential2
    STDMETHOD(GetUserSid)(LPWSTR* ppwszSid) override;

    // 由提供程序在场景确定后调用
    void SetContext(bool unlock, const std::wstring& defaultUser,
                    const std::wstring& userSid, const LUID& luid);

private:
    ~CPortalCredential();

    LONG _ref;
    LUID _luid = {};
    ICredentialProviderCredentialEvents* _events = nullptr;
    bool _unlock = false;
    std::wstring _userSid;                 // 解锁时认领的用户，磁贴靠它才会出现在解锁屏
    LPWSTR _fields[FIELD_COUNT] = {};
};

// 提供程序：管理一块磁贴
class CPortalProvider : public ICredentialProvider, public ICredentialProviderSetUserArray
{
public:
    CPortalProvider();

    // IUnknown
    STDMETHOD(QueryInterface)(REFIID riid, void** ppv) override;
    STDMETHOD_(ULONG, AddRef)() override;
    STDMETHOD_(ULONG, Release)() override;

    // ICredentialProvider
    STDMETHOD(SetUsageScenario)(CREDENTIAL_PROVIDER_USAGE_SCENARIO cpus, DWORD dwFlags) override;
    STDMETHOD(SetSerialization)(const CREDENTIAL_PROVIDER_CREDENTIAL_SERIALIZATION* pcpcs) override;
    STDMETHOD(Advise)(ICredentialProviderEvents* pcpe, UINT_PTR upAdviseContext) override;
    STDMETHOD(UnAdvise)() override;
    STDMETHOD(GetFieldDescriptorCount)(DWORD* pdwCount) override;
    STDMETHOD(GetFieldDescriptorAt)(DWORD dwIndex, CREDENTIAL_PROVIDER_FIELD_DESCRIPTOR** ppcpfd) override;
    STDMETHOD(GetCredentialCount)(DWORD* pdwCount, DWORD* pdwDefault, BOOL* pbAutoLogonWithDefault) override;
    STDMETHOD(GetCredentialAt)(DWORD dwIndex, ICredentialProviderCredential** ppcpc) override;

    // ICredentialProviderSetUserArray
    STDMETHOD(SetUserArray)(ICredentialProviderUserArray* users) override;

private:
    ~CPortalProvider();

    LONG _ref;
    LUID _luid = {};
    CREDENTIAL_PROVIDER_USAGE_SCENARIO _cpus = CPUS_INVALID;
    CPortalCredential* _credential = nullptr;
    std::wstring _defaultUser;
    std::wstring _userSid;
};
