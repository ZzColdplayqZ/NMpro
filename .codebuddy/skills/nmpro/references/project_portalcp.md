---
name: PortalCP 登录界面网络认证组件
description: 域内 COM 凭据提供程序 PortalCP 的需求边界、已确认的设计取舍（5 字段磁贴、域账号预填但可编辑、失败放行、解锁也提交、不做 GPO）与 2026-10-15 实测跑通的 H3C portal 协议细节、本机登录与锁屏路径（含必须补域名前缀、别用 cpus/_unlock 判断解锁、SetUserArray 要清上下文这几个坑）
type: project
---

PortalCP 是在本工作区内新建的项目（2026-10-15 立项）：做一个域内分发的 COM 凭据提供程序（x64 DLL + GPO），在 Windows 登录界面加输入框，把用户填的网络认证账号/密码通过 H3C Portal 协议提交给防火墙（现场是设备本地 portal，页面 `https://10.20.0.1/portal/`，靠 `<button type="submit">` 表单提交），认证通过后再完成域账号登录。

已确认的设计取舍（用户逐个选定的，不要再改动方向）：
- 只做 Win10/11 x64，DLL 放 `%SystemRoot%\System32`，不做 Win7/32 位分支
- **自建整块磁贴**，5 个字段：域账号、域密码、认证服务器地址、网络认证账号、网络认证密码（不包裹系统密码磁贴）
- **先不强制**：保留系统自带密码磁贴、不做 Credential Provider Filter，先灰度验证
- **portal 认证失败一律放行**：仍完成 Windows 登录，磁贴里显示原因 + 记日志。理由：DLL 出问题或防火墙抖动会导致整批人登不进机器，这是最不能接受的后果
- **登录和解锁都提交**：域账号由系统给出的用户名预填，用户要重输域密码 + 网络认证密码（密码不记忆）；解锁时最多同步等约 4 秒，等不到先放行解锁，后台线程跑完再记日志
- 认证服务器地址**由用户手填 + 记忆**（不锁定只读），密码绝不落盘；记忆放 `HKLM\SOFTWARE\<产品>\PortalCP`
- 掉线后的自动重认证（常驻组件）**下期再做**，本期只做登录/解锁
- **不做 GPO 分发**（2026-10-15 用户明确）：目标只是"终端能正常登录域账号和 portal 账号"，手动提权跑 `install.bat` 装到目标机器即可，不打包 GPO / 安装包（原方案里的 GPO 部分作废）

当前进度（2026-10-15）：**协议已实测跑通**，脚本在 `PortalCP/tools/`（`portal_probe.py` 探针、`portal_verify.py` 下线/重认证验证），原始请求响应留在 `PortalCP/tools/portal_probe_out/`。实测结论：

- 认证：`POST https://10.20.0.1/portal/logon.cgi`，`Content-Type: application/x-www-form-urlencoded`，body 仅三个字段 `PtUser=<账号>&PtPwd=<密码>&PtButton=Logon`。页面是 GBK，密码**无客户端加密、无 token、无 Cookie 会话**（`pt_private.js` 里也没有编码逻辑）。
- 响应判定（按全文关键字即可，都能从页面 title 直接读）：`<title>认证成功</title>`+`恭喜！您已登录成功！` = 成功（2816 字节）；`<title>用户在线</title>` = 该 IP 已在线（2836 字节）；`<title>上线失败</title>`+`登录失败！请重试！` = 凭据错（4934 字节，仍是登录页）；`<title>下线成功</title>` = 已下线。
- 下线：同一个 URL 发 `PtButton=Logoff`（不带账号密码）。
- **最大的坑：IP 已在线时防火墙完全忽略提交的凭据，一律回「用户在线」页**（用不存在的用户名+任意密码验证过）。所以「拿到在线页」≠「凭据正确」；反过来说重复提交是幂等无害的，CP 在登录/解锁时无脑提交是安全的。要验证凭据真实性必须先 logoff。
- HTTP 层无状态，GET `/portal/` 任何时候都返回登录页，**不能**用它判断在线状态；在线态只靠 IP 会话维系。
- 内网自签证书 + 老 cipher：Python 侧必须 `set_ciphers("DEFAULT:@SECLEVEL=1")` 且带 `OP_LEGACY_SERVER_CONNECT`，否则只报 `SSLV3_ALERT_HANDSHAKE_FAILURE`；C++ 侧要相应放宽 TLS 版本/套件。
- 用户给的 test01 测试账号实测有效（密码不落库、不记这里）；本机 10.21.206.4 实测跑过一次完整的 下线→错密码→重认证 循环，窗口约 2 秒断网。
- 请求头要同时带 `Referer: https://<地址>/portal/` **和** `Origin: https://<地址>/portal`：不带 Origin 时下线请求不生效（疑似 H3C HTTPD 的 SAMEORIGIN/CSRF 校验），补上后立刻正常。浏览器表单本来就会带，DLL 照带最稳。
- **C++ 侧 TLS 已实测无坑**（2026-10-15）：Windows 自带 schannel 版 curl 直连 10.20.0.1:443 一次握手成功，只要跳过自签证书校验（`curl -k`）即可，协议版本/cipher 都没被挡；`PortalCP/tools/portal_verify_schannel.ps1` 走完整「下线→认证」并拿到「认证成功」页。Python 需要 `SECLEVEL=1` 纯粹是 OpenSSL 自身策略严，SChannel 不受影响。DLL 里只需忽略证书错误（WinHTTP: `SECURITY_FLAG_IGNORE_UNKNOWN_CA | IGNORE_CERT_CN_INVALID | IGNORE_CERT_DATE_INVALID`）。
- 注意 H3C HTTPD 不回 `close_notify`，curl 会报 (56) `server closed abruptly`，属正常现象、数据完整；WinHTTP 对此容忍。

工具链与 C++ 侧进度（以上均在 2026-10-15 当天完成）：
- 已装 VS 2022 Build Tools（MSVC 14.44.35207 Hostx64/x64 + Windows 11 SDK 10.0.22621），路径 `C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools`；本机没有完整 VS IDE，编译靠 `PortalCP\test\build.bat`（内部 call vcvars64.bat + `cl /utf-8`），只需最小工具集。**装完 C 盘只剩 10.7 GB，别再往 C 盘堆大东西**。
- **C++/WinHTTP 端到端已实测跑通**：`PortalCP\test\portal_test.cpp`（WinHTTP + `SECURITY_FLAG_IGNORE_UNKNOWN_CA|CERT_CN_INVALID|CERT_DATE_INVALID|CERT_WRONG_USAGE` 忽略自签证书 + Referer/Origin 头 + GBK→UTF-8 解码），命令 `portal_test.exe <url> <user> <pwd> [--logoff]`；实测 `--logoff` 后重新认证拿到「认证成功」（2816 字节 / ~100ms），全程约 2 秒断网。凭据提供程序要做的网络部分，这里已经全部验证过。
- 写脚本的两个坑（踩过）：PS 5.1 按 ANSI 读**无 BOM** 的 .ps1，中文会乱码到语法解析失败 → .ps1 要存 UTF-8 **带 BOM**；批处理里含 `(x86)` 的变量不能出现在 `if (...)` 括号块内（cmd 会把 `)` 当块结束符报 `\Microsoft was unexpected`），改用 `goto` 标签。

**实现已落地（2026-10-15，不上 GPO、手动安装）**：`PortalCP\src\` 7 个文件（PortalCP.cpp 类工厂+自注册、PortalProvider.cpp、PortalCredential.cpp、PortalAuth.cpp、PortalCommon.cpp、PortalCP.h、PortalCP.def）→ `src\build.bat` 编译出 `build\PortalCP.dll`（x64 / `/MT` 静态 CRT / ~190KB / 零警告）；项目根的 `install.bat`、`uninstall.bat` 提权运行，把 DLL 复制到 `System32` 后 `regsvr32 /s`，DLL 自己的 `DllRegisterServer` 写 HKLM 那两个键（`SOFTWARE\Classes\CLSID\{...}\InprocServer32` 与 `...\Authentication\Credential Providers\{...}`）。CLSID `{2F9A5C31-7E4B-4A82-9D16-8C3E5B7A0D41}`。日志在 `%ProgramData%\PortalCP\PortalCP.log`（UTF-16 **带 BOM**，用 `Get-Content -Encoding Unicode` 读；BOM 只在新文件时写）。
- **本机登录路径已实测通过**（2026-10-15 17:21，日志 `Windows 登录结果：0x00000000`）。踩过的坑：`CredPackAuthenticationBuffer` 收到不带 `域名\` 前缀的裸账号时，生成的凭据块 `LogonDomainName` 为空，LSA 一律回 `0xC000006D`（用户名或密码不正确），极易误判成密码错。已修：提交前按机器是否加域自动补前缀（`LocalOrDomainName()`，加域取域名、未加域取 `%COMPUTERNAME%`），用户自己写了 `域\账号` 或 UPN 则原样提交。本机测试环境是未加域的本地账号 `zhouzijian`（登录场景系统同样会给出当前用户，所以也会认领 SID + 只读预填，不是"其他用户"形态）。
- **登录路径完整跑通**（2026-10-15 17:29）：同一次里 `网络认证：… 结果=认证成功` + `Windows 登录结果：0x00000000`。**锁屏路径同一天 17:49 也跑通**（`网络认证 账号=test01` + `Windows 登录结果：0x00000000`，耗时 78ms，结果页是"该地址已在线"因为当时 IP 本来就在线）。注意 `结果=该地址已在线` 只说明这个 IP 本来就在线、防火墙会忽略提交的凭据，**不代表凭据正确**；要先 logoff 才会看到「认证成功」页。
- **锁屏界面已实测通过**（2026-10-15 17:44，三次 `Windows 登录结果：0x00000000`；且锁屏前未保存的记事本在解锁后**仍在**，说明会话被正确复用，不会被当成"重新登录"注销）。
- **锁屏路径的坑（都已修）** —— 核心教训：**别用 `cpus` / `_unlock` 判断是不是解锁**。本机在锁屏界面上，Windows 传进来的**始终是 `CPUS_LOGON`**（场景标记由 LogonUI 更早定下，与 provider 返回什么无关）。这一个错误假设接连害了两处，都是"只看系统实际给了什么"才修对的：
  1. **域账号框一直是空的**：`SetContext` 的预填、`GetFieldState` 的只读/焦点曾经都看 `_unlock` → 永远 false → 预填和只读全部落空。已修：一律只看"系统有没有给出用户名"（`userPrefilled`）；系统没给就保持可编辑（只读 + 空值 = 既进不去也填不了，等于把门锁死）。
  2. **左下角没有用户头像、磁贴和系统密码磁贴重复显示两张卡**（2026-10-15 18:02 已修并实测合并）：`GetUserSid` 曾经是 `if (!_unlock || _userSid.empty()) return S_OK` → 恒返回 nullptr → 磁贴永远是"其他用户"形态，而"其他用户"磁贴本来就没有头像，且系统那张 `zhouzijian` 的卡会另行显示。已修：**只看 `_userSid` 是否为空**。`SetUserArray` 拿到的 SID 存下来（Provider `_userSid` → 凭据 `_userSid`），`GetUserSid` 用它返回（`CoTaskMemAlloc` 分配，系统负责 `CoTaskMemFree`）；`_luid` 也用同一 SID 经 `FindLogonLuid` 找出来备用。
  3. 副作用：登录场景系统也会给用户（本机 `用户数=1`），所以登录界面同样会认领 + 预填。
  4. **域账号框最终定为"预填但可编辑"，推翻最初的"只读预填"**（2026-10-15 用户同意后改）：本机的"其他用户"入口在 LogonUI 上**不一定出现**（用户实测在锁屏界面找不到那一项），只读就等于再也登不了别的域账号。现在 `GetFieldState` 对 `FIELD_DOMAIN_USER` 返回 `CPFIS_NONE`（可编辑、不抢焦点），`FIELD_DOMAIN_PASS` 仍是 `CPFIS_FOCUSED` —— 光标照样直接落密码框，想换账号点一下即可，两边都不耽误。
  5. `SetUserArray` 里**每次下发都整体清空 `_defaultUser`/`_userSid`/`_luid`**（2026-10-15 改）：原来 `count==0` 时直接 return、保留上一轮的值，导致进"其他用户"屏时磁贴仍认领上一个用户 → 归到那个用户名下 → 那一屏看不到我们的磁贴。清空后可编辑形态才出得来。
- 因此 `GetSerialization` 里"`_unlock` 为真就往序列化末尾追加 LUID、走 `KERB_INTERACTIVE_UNLOCK_LOGON`"那条分支在本机环境**从未被执行过**，是未实测路径（留着以防别的环境真传 `CPUS_UNLOCK_WORKSTATION`，但别当作验证过）。实际生效的是不带 LUID 的 `KERB_INTERACTIVE_LOGON`——实测足以解锁且会话保留，原因是"恢复哪个会话"由 LogonUI 决定，凭据结构只管身份验证。
- 实现取舍：**不做全局 filter**（系统自带密码磁贴保留，认不上也不会把人锁在门外）；**不用后台线程**，靠 WinHTTP 超时（连接 2.5s / 收 4s）把解锁阻塞限制在几秒内；**不做登录界面错误提示**，portal 结果只进日志；认证前**不先下线**（在线时提交会回"用户在线"，但那说明本来就通网，没必要断一次）。
- 编译踩的坑：C++ 里 `const` 全局默认**内部链接**，跨 cpp 共享必须写 `extern const`；`CredPackAuthenticationBuffer` 在 `credui.lib`；`SECURITY_LOGON_SESSION_DATA::Sid` 是裸 `PSID`（不是 LSA_UNICODE_STRING）；用户数组取项是 `ICredentialProviderUserArray::GetAt`（不是 GetUserAt）；漏实现 `GetSubmitButtonValue` 会导致类无法实例化；`CredentialProvider` 的解锁 LUID 没有 `PKEY_Identity_LogonId` 可取，得自己 `LsaEnumerateLogonSessions` 按 SID 匹配。

**Why:** 现场入网必须先过防火墙 portal 认证，但认证前域控可达性/防火墙行为都不明朗，所以每一步都按"不能让人登不进机器"来定；协议细节各版本 H3C 差异大，必须先抓真实请求。

**How to apply:** 讨论 PortalCP 时默认沿用上面这些取舍；改方向前先确认。写 C++ 前需先装 VS Build Tools + Windows SDK（本机原本没有任何编译工具链，`py` 只是 Python 启动器）。本机 10.21.206.4 可直连 10.20.0.1 的 80/443。
