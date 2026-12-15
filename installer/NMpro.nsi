; ============================================================
;  网络综合管理系统（NMpro）- NSIS 安装包脚本
;  编译： scripts\build_installer.ps1
;  或：   "C:\Program Files (x86)\NSIS\makensis.exe" installer\NMpro.nsi
;
;  注意：
;   1. 本文件必须保存为 UTF-8 with BOM；
;   2. 单引号字符串里的 $变量 不会被展开，所有用到运行期变量的地方一律用双引号。
; ============================================================

Unicode true

!include "MUI2.nsh"
!include "FileFunc.nsh"
!include "x64.nsh"

!define ROOT "${__FILEDIR__}\.."
!define SOURCE_DIR "${ROOT}\dist\NMpro"
!define APP_NAME "网络综合管理系统"
!define APP_VERSION "NMpro_5.59"
!define APP_VERSION4 "5.59.0.0"
!define APP_PUBLISHER "内部审计工具"
!define APP_EXE "NMpro.exe"
!define TASK_NAME "NMpro"
!define REG_PATH "Software\Microsoft\Windows\CurrentVersion\Uninstall\NMpro"
!define FW_RULE_SYSLOG "网络综合管理系统-Syslog-514-UDP"
!define FW_RULE_WEB "网络综合管理系统-Web-8080-TCP"
!define FW_RULE_WEB_HTTPS "网络综合管理系统-Web-HTTPS-8443-TCP"
!define FW_RULE_TFTP "网络综合管理系统-TFTP-69-UDP"
; 改名前的旧规则名（前缀是「URL审计」），安装与卸载时各补一刀删掉，免得升级后残留在防火墙里
!define FW_RULE_OLD_SYSLOG "URL审计-Syslog-514-UDP"
!define FW_RULE_OLD_WEB "URL审计-Web-8080-TCP"
!define FW_RULE_OLD_WEB_HTTPS "URL审计-Web-HTTPS-8443-TCP"
!define FW_RULE_OLD_TFTP "URL审计-TFTP-69-UDP"

; 安装包名（安装向导标题）固定为 NMpro_<版本名>；控制面板里的显示名走上面的 APP_NAME
Name "${APP_VERSION}"
; 安装包文件名同理：APP_VERSION 本身已带 NMpro_ 前缀
OutFile "${ROOT}\dist\${APP_VERSION}.exe"
InstallDir "$PROGRAMFILES64\NMpro"
InstallDirRegKey HKLM "Software\NMpro" "InstallDir"
RequestExecutionLevel admin
SetCompressor /SOLID lzma
ShowInstDetails show
ShowUninstDetails show

VIProductVersion "${APP_VERSION4}"
VIAddVersionKey /LANG=2052 "ProductName" "${APP_NAME}"
VIAddVersionKey /LANG=2052 "FileDescription" "${APP_NAME} 安装程序"
VIAddVersionKey /LANG=2052 "FileVersion" "${APP_VERSION4}"
VIAddVersionKey /LANG=2052 "ProductVersion" "${APP_VERSION}"
VIAddVersionKey /LANG=2052 "CompanyName" "${APP_PUBLISHER}"
VIAddVersionKey /LANG=2052 "LegalCopyright" "${APP_PUBLISHER}"

; ------------------------------------------------------------ 安装界面
!define MUI_ICON "${ROOT}\assets\app.ico"
!define MUI_UNICON "${ROOT}\assets\app.ico"
!define MUI_ABORTWARNING

!define MUI_WELCOMEPAGE_TITLE "欢迎安装 ${APP_NAME}"
!define MUI_WELCOMEPAGE_TEXT "安装程序将把 ${APP_NAME} 安装到您的电脑。$\r$\n$\r$\n本系统用于接收防火墙通过 syslog 上报的 URL 访问日志，按黑白名单判定非法访问并留档，同时提供网页端查询与配置。$\r$\n$\r$\n点击“下一步”继续。"

!define MUI_FINISHPAGE_TITLE "${APP_NAME} 安装完成"
!define MUI_FINISHPAGE_TEXT "安装程序已完成 ${APP_NAME} 的安装。$\r$\n$\r$\n网页端默认账号：admin$\r$\n默认密码：admin123（请在网页端“系统配置”里尽快修改）"
!define MUI_FINISHPAGE_RUN "$INSTDIR\${APP_EXE}"
!define MUI_FINISHPAGE_RUN_TEXT "立即启动 ${APP_NAME}"
!define MUI_FINISHPAGE_SHOWREADME "$INSTDIR\docs"
!define MUI_FINISHPAGE_SHOWREADME_TEXT "打开文档目录"
!define MUI_FINISHPAGE_SHOWREADME_NOTCHECKED

!insertmacro MUI_PAGE_WELCOME
!insertmacro MUI_PAGE_DIRECTORY
!insertmacro MUI_PAGE_COMPONENTS
!insertmacro MUI_PAGE_INSTFILES
!insertmacro MUI_PAGE_FINISH

!insertmacro MUI_UNPAGE_CONFIRM
!insertmacro MUI_UNPAGE_INSTFILES
!insertmacro MUI_UNPAGE_FINISH

!insertmacro MUI_LANGUAGE "SimpChinese"

; ------------------------------------------------------------ 安装内容
Section "主程序（必需）" SEC_MAIN
  SectionIn RO
  SetShellVarContext all

  ; 升级安装时先结束正在运行的实例
  nsExec::ExecToLog "taskkill /IM ${APP_EXE} /F"
  ; 5.10 起程序名由 UrlAuditServer 改成 NMpro。装到新目录前先把旧版进程收掉，
  ; 否则旧实例会一直占着 514/8080 端口；旧目录本身不动，数据留在那儿供手工迁移。
  nsExec::ExecToLog "taskkill /IM UrlAuditServer.exe /F"

  SetOutPath "$INSTDIR"
  File /r "${SOURCE_DIR}\*.*"

  ; 开机自启脚本（安装/卸载时调用）
  SetOutPath "$INSTDIR\scripts"
  File "${ROOT}\scripts\register_autostart.ps1"
  File "${ROOT}\scripts\unregister_autostart.ps1"

  ; 旧版留下的自启任务名还是 UrlAuditServer，不清掉的话开机会把旧目录的 exe 一起拉起来
  nsExec::ExecToLog "powershell.exe -NoProfile -ExecutionPolicy Bypass -File $\"$INSTDIR\scripts\unregister_autostart.ps1$\" -TaskName UrlAuditServer"

  ; 文档
  SetOutPath "$INSTDIR\docs"
  File "${ROOT}\README.md"
  File "${ROOT}\requirements.txt"

  SetOutPath "$INSTDIR"
  ; 非法记录默认保存在安装目录下的 data 目录，并把它写进 data_dir.txt
  ; （升级安装时会覆盖旧版本留下的 ProgramData 指向）
  CreateDirectory "$INSTDIR\data"
  ClearErrors
  FileOpen $0 "$INSTDIR\data_dir.txt" w
  FileWrite $0 "$INSTDIR\data"
  FileClose $0

  ; 装在 Program Files 下时普通用户默认没有写权限，这里授予 data 目录可写
  nsExec::ExecToLog "icacls $\"$INSTDIR\data$\" /grant *S-1-5-32-545:(OI)(CI)M /T /C"
  nsExec::ExecToLog "icacls $\"$INSTDIR\data_dir.txt$\" /grant *S-1-5-32-545:M"

  ; 改名前的旧快捷方式与开始菜单项，名字已经对不上，顺手清掉
  Delete "$DESKTOP\URL访问审计系统.lnk"
  Delete "$SMPROGRAMS\URL访问审计系统\URL访问审计系统.lnk"
  Delete "$SMPROGRAMS\URL访问审计系统\卸载 URL访问审计系统.lnk"
  RMDir "$SMPROGRAMS\URL访问审计系统"

  ; 开始菜单
  CreateDirectory "$SMPROGRAMS\${APP_NAME}"
  CreateShortCut "$SMPROGRAMS\${APP_NAME}\${APP_NAME}.lnk" "$INSTDIR\${APP_EXE}"
  CreateShortCut "$SMPROGRAMS\${APP_NAME}\卸载 ${APP_NAME}.lnk" "$INSTDIR\uninstall.exe"

  WriteUninstaller "$INSTDIR\uninstall.exe"

  ; 写入“添加/删除程序”信息
  WriteRegStr HKLM "Software\NMpro" "InstallDir" "$INSTDIR"
  WriteRegStr HKLM "${REG_PATH}" "DisplayName" "${APP_NAME}"
  WriteRegStr HKLM "${REG_PATH}" "DisplayVersion" "${APP_VERSION}"
  WriteRegStr HKLM "${REG_PATH}" "Publisher" "${APP_PUBLISHER}"
  WriteRegStr HKLM "${REG_PATH}" "UninstallString" "$\"$INSTDIR\uninstall.exe$\""
  WriteRegStr HKLM "${REG_PATH}" "QuietUninstallString" "$\"$INSTDIR\uninstall.exe$\" /S"
  WriteRegStr HKLM "${REG_PATH}" "InstallLocation" "$INSTDIR"
  WriteRegStr HKLM "${REG_PATH}" "DisplayIcon" "$INSTDIR\${APP_EXE}"
  WriteRegDWORD HKLM "${REG_PATH}" "NoModify" 1
  WriteRegDWORD HKLM "${REG_PATH}" "NoRepair" 1
  ${GetSize} "$INSTDIR" "/S=0K" $0 $1 $2
  IntFmt $0 "0x%08X" $0
  WriteRegDWORD HKLM "${REG_PATH}" "EstimatedSize" "$0"
SectionEnd

Section "开机自动启动（后台运行，推荐服务器使用）" SEC_AUTOSTART_SVC
  nsExec::ExecToLog "powershell.exe -NoProfile -ExecutionPolicy Bypass -File $\"$INSTDIR\scripts\register_autostart.ps1$\" -ExePath $\"$INSTDIR\${APP_EXE}$\" -TaskName ${TASK_NAME} -Mode Service"
SectionEnd

Section /o "开机自动启动（登录后显示界面）" SEC_AUTOSTART_GUI
  ; 与上一项同时勾选时，以后台服务为准
  nsExec::ExecToLog "powershell.exe -NoProfile -ExecutionPolicy Bypass -File $\"$INSTDIR\scripts\register_autostart.ps1$\" -ExePath $\"$INSTDIR\${APP_EXE}$\" -TaskName ${TASK_NAME} -Mode Gui"
SectionEnd

Section "放行 Windows 防火墙端口（514/UDP、69/UDP、8080/TCP、8443/TCP）" SEC_FIREWALL
  nsExec::ExecToLog "netsh advfirewall firewall delete rule name=$\"${FW_RULE_SYSLOG}$\""
  nsExec::ExecToLog "netsh advfirewall firewall delete rule name=$\"${FW_RULE_WEB}$\""
  nsExec::ExecToLog "netsh advfirewall firewall delete rule name=$\"${FW_RULE_WEB_HTTPS}$\""
  nsExec::ExecToLog "netsh advfirewall firewall delete rule name=$\"${FW_RULE_TFTP}$\""
  ; 旧前缀（URL审计）的规则一起收掉，否则升级后防火墙里新旧两条并存
  nsExec::ExecToLog "netsh advfirewall firewall delete rule name=$\"${FW_RULE_OLD_SYSLOG}$\""
  nsExec::ExecToLog "netsh advfirewall firewall delete rule name=$\"${FW_RULE_OLD_WEB}$\""
  nsExec::ExecToLog "netsh advfirewall firewall delete rule name=$\"${FW_RULE_OLD_WEB_HTTPS}$\""
  nsExec::ExecToLog "netsh advfirewall firewall delete rule name=$\"${FW_RULE_OLD_TFTP}$\""
  nsExec::ExecToLog "netsh advfirewall firewall add rule name=$\"${FW_RULE_SYSLOG}$\" dir=in action=allow protocol=UDP localport=514"
  nsExec::ExecToLog "netsh advfirewall firewall add rule name=$\"${FW_RULE_WEB}$\" dir=in action=allow protocol=TCP localport=8080"
  nsExec::ExecToLog "netsh advfirewall firewall add rule name=$\"${FW_RULE_WEB_HTTPS}$\" dir=in action=allow protocol=TCP localport=8443"
  ; TFTP 服务：交换机把配置存回本机 / 从本机取配置文件，走的是 UDP 69
  nsExec::ExecToLog "netsh advfirewall firewall add rule name=$\"${FW_RULE_TFTP}$\" dir=in action=allow protocol=UDP localport=69"
SectionEnd

Section "创建桌面快捷方式" SEC_DESKTOP
  SetShellVarContext all
  CreateShortCut "$DESKTOP\${APP_NAME}.lnk" "$INSTDIR\${APP_EXE}"
SectionEnd

!insertmacro MUI_FUNCTION_DESCRIPTION_BEGIN
  !insertmacro MUI_DESCRIPTION_TEXT ${SEC_MAIN} "程序主体文件，必须安装。"
  !insertmacro MUI_DESCRIPTION_TEXT ${SEC_AUTOSTART_SVC} "注册成 SYSTEM 计划任务，开机即在后台运行，不需要登录桌面。推荐服务器使用。"
  !insertmacro MUI_DESCRIPTION_TEXT ${SEC_AUTOSTART_GUI} "登录桌面后自动打开图形界面。与上一项同时勾选时，以后台服务为准。"
  !insertmacro MUI_DESCRIPTION_TEXT ${SEC_FIREWALL} "自动放行日志接收端口 514/UDP、TFTP 服务端口 69/UDP、网页端口 8080/TCP 和网页 HTTPS 端口 8443/TCP。"
  !insertmacro MUI_DESCRIPTION_TEXT ${SEC_DESKTOP} "在所有用户的桌面上创建快捷方式。"
!insertmacro MUI_FUNCTION_DESCRIPTION_END

; ------------------------------------------------------------ 卸载内容
Section "Uninstall"
  SetShellVarContext all

  nsExec::ExecToLog "taskkill /IM ${APP_EXE} /F"
  nsExec::ExecToLog "powershell.exe -NoProfile -ExecutionPolicy Bypass -File $\"$INSTDIR\scripts\unregister_autostart.ps1$\" -TaskName ${TASK_NAME}"
  ; 补一刀：旧版（UrlAuditServer）的自启任务若是安装时没清干净，这里一起收掉
  nsExec::ExecToLog "powershell.exe -NoProfile -ExecutionPolicy Bypass -File $\"$INSTDIR\scripts\unregister_autostart.ps1$\" -TaskName UrlAuditServer"
  nsExec::ExecToLog "netsh advfirewall firewall delete rule name=$\"${FW_RULE_SYSLOG}$\""
  nsExec::ExecToLog "netsh advfirewall firewall delete rule name=$\"${FW_RULE_WEB}$\""
  nsExec::ExecToLog "netsh advfirewall firewall delete rule name=$\"${FW_RULE_WEB_HTTPS}$\""
  nsExec::ExecToLog "netsh advfirewall firewall delete rule name=$\"${FW_RULE_TFTP}$\""
  ; 旧前缀（URL审计）的规则一并收掉
  nsExec::ExecToLog "netsh advfirewall firewall delete rule name=$\"${FW_RULE_OLD_SYSLOG}$\""
  nsExec::ExecToLog "netsh advfirewall firewall delete rule name=$\"${FW_RULE_OLD_WEB}$\""
  nsExec::ExecToLog "netsh advfirewall firewall delete rule name=$\"${FW_RULE_OLD_WEB_HTTPS}$\""
  nsExec::ExecToLog "netsh advfirewall firewall delete rule name=$\"${FW_RULE_OLD_TFTP}$\""

  Delete "$SMPROGRAMS\${APP_NAME}\${APP_NAME}.lnk"
  Delete "$SMPROGRAMS\${APP_NAME}\卸载 ${APP_NAME}.lnk"
  RMDir "$SMPROGRAMS\${APP_NAME}"
  Delete "$DESKTOP\${APP_NAME}.lnk"
  ; 改名前的旧快捷方式，名字对不上，一并清掉
  Delete "$SMPROGRAMS\URL访问审计系统\URL访问审计系统.lnk"
  Delete "$SMPROGRAMS\URL访问审计系统\卸载 URL访问审计系统.lnk"
  RMDir "$SMPROGRAMS\URL访问审计系统"
  Delete "$DESKTOP\URL访问审计系统.lnk"

  Delete "$INSTDIR\${APP_EXE}"
  Delete "$INSTDIR\data_dir.txt"
  RMDir /r "$INSTDIR\_internal"
  RMDir /r "$INSTDIR\scripts"
  RMDir /r "$INSTDIR\docs"
  Delete "$INSTDIR\uninstall.exe"
  RMDir "$INSTDIR"

  DeleteRegKey HKLM "${REG_PATH}"
  DeleteRegKey HKLM "Software\NMpro"

  ; 说明：默认保存在安装目录 data 子目录里的数据库和配置会被保留，需要时请手动清理
SectionEnd

; ------------------------------------------------------------ 回调函数
Function .onInit
  ${IfNot} ${RunningX64}
    MessageBox MB_ICONSTOP "本程序仅支持 64 位 Windows。"
    Abort
  ${EndIf}
  SetRegView 64
  ; 关闭文件系统重定向，确保写入的是真正的 C:\Program Files
  ${DisableX64FSRedirection}
FunctionEnd

Function un.onInit
  SetRegView 64
  ${DisableX64FSRedirection}
FunctionEnd

Function .onGUIEnd
  ${EnableX64FSRedirection}
FunctionEnd

Function un.onGUIEnd
  ${EnableX64FSRedirection}
FunctionEnd
