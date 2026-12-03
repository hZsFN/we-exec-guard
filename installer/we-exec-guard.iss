; Wallpaper Engine 可执行文件探测 (WE-Exec-Guard) —— Inno Setup 6 安装包脚本
; 保留现代 Windows 11 安装向导交互、自定义目录选择、中英文多语言、计划任务开机自启与日志记录。

#define MyAppName "Wallpaper Engine 可执行文件探测"
#define MyAppShortName "WE-Exec-Guard"
#define MyAppVersion "1.0.0"
#define MyAppPublisher "hZsFN"
#define MyAppURL "https://github.com/hZsFN/we-exec-guard"
#define MyAppExeName "we-exec-guard.exe"

; 仓库根目录
#ifndef RepoDir
  #define RepoDir "C:\Users\13941\antigravity\we-exec-guard"
#endif

[Setup]
; 本项目专属 AppId GUID（与任何其他软件完全隔离，升级安装保持同一标识）
AppId={{D7412F38-574F-43F3-8F02-4D75C12842D8}
AppName={#MyAppName}
AppVersion={#MyAppVersion}
AppVerName={#MyAppName} {#MyAppVersion}
AppPublisher={#MyAppPublisher}
AppPublisherURL={#MyAppURL}
AppSupportURL={#MyAppURL}
AppUpdatesURL={#MyAppURL}/releases
VersionInfoVersion={#MyAppVersion}
VersionInfoDescription={#MyAppName} 安装程序
VersionInfoCompany={#MyAppPublisher}
VersionInfoCopyright=MIT
DefaultDirName={autopf}\{#MyAppShortName}
DefaultGroupName={#MyAppName}
AllowNoIcons=yes
DisableProgramGroupPage=yes
DisableDirPage=no
UsePreviousAppDir=yes
LicenseFile={#RepoDir}\LICENSE
OutputDir={#RepoDir}\release
OutputBaseFilename=WE-Exec-Guard-{#MyAppVersion}-setup
SetupIconFile={#RepoDir}\assets\app.ico
UninstallDisplayIcon={app}\{#MyAppExeName}
UninstallDisplayName={#MyAppName}
Compression=lzma2/max
SolidCompression=yes
WizardStyle=modern dynamic windows11
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
PrivilegesRequired=admin
CloseApplications=yes
RestartApplications=no
MinVersion=10.0
SetupLogging=yes

[Languages]
Name: "zh"; MessagesFile: "{#RepoDir}\installer\ChineseSimplified.isl"
Name: "en"; MessagesFile: "compiler:Default.isl"

[Tasks]
Name: "desktopicon"; Description: "创建桌面快捷方式"; GroupDescription: "附加任务："; Flags: unchecked
Name: "autostart"; Description: "开机自动启动（计划任务，登录后 0 延迟最高权限后台守护）"; GroupDescription: "附加任务："; Flags: unchecked

[Files]
Source: "{#RepoDir}\target\release\{#MyAppExeName}"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#RepoDir}\LICENSE"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#RepoDir}\README.md"; DestDir: "{app}"; Flags: ignoreversion

[Icons]
Name: "{group}\{#MyAppName}"; Filename: "{app}\{#MyAppExeName}"; WorkingDir: "{app}"
Name: "{group}\卸载 {#MyAppName}"; Filename: "{uninstallexe}"
Name: "{autodesktop}\{#MyAppName}"; Filename: "{app}\{#MyAppExeName}"; WorkingDir: "{app}"; Tasks: desktopicon

[Run]
Filename: "{app}\{#MyAppExeName}"; Parameters: "--autostart-on"; Flags: runhidden waituntilterminated; Tasks: autostart; StatusMsg: "正在注册开机自启（计划任务）…"
Filename: "{app}\{#MyAppExeName}"; Description: "立即启动 {#MyAppName}"; Flags: nowait postinstall skipifsilent

[UninstallRun]
Filename: "{app}\{#MyAppExeName}"; Parameters: "--autostart-off"; Flags: runhidden waituntilterminated; RunOnceId: "RemoveAutostart"

[Code]
// 安装/升级/卸载前先结束运行中的 we-exec-guard.exe，避免文件被占用导致替换失败。
procedure StopRunningProcesses();
var
  ResultCode: Integer;
begin
  Exec('taskkill.exe', '/F /IM {#MyAppExeName}', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
  Sleep(400);
end;

function PrepareToInstall(var NeedsRestart: Boolean): String;
begin
  StopRunningProcesses();
  Result := '';
end;

function InitializeUninstall(): Boolean;
begin
  StopRunningProcesses();
  Result := True;
end;

procedure CurStepChanged(CurStep: TSetupStep);
var
  ProgramDataDir: String;
begin
  if CurStep = ssPostInstall then
  begin
    ProgramDataDir := ExpandConstant('{commonappdata}\WEExecGuard');
    if DirExists(ProgramDataDir) then
      Log('existing guard data kept at ' + ProgramDataDir);
  end;
end;
