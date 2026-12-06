<div align="center">

# Wallpaper Engine 可执行文件探测 (WE-Exec-Guard)

[![Powered by 哈基米](https://img.shields.io/badge/Powered%20by-%E5%93%88%E5%9F%BA%E7%B1%B3-ff69b4?style=for-the-badge)](https://github.com/hZsFN/we-exec-guard)
[![Release](https://img.shields.io/badge/Release-v1.1.0-1e88e5?style=for-the-badge)](https://github.com/hZsFN/we-exec-guard/releases)
[![Rust](https://img.shields.io/badge/Rust-Edition%202024-orange?style=for-the-badge&logo=rust)](https://www.rust-lang.org/)
[![Platform](https://img.shields.io/badge/Windows-10%20%2F%2011%20x64-0078d6?style=for-the-badge&logo=windows)](https://github.com/hZsFN/we-exec-guard)
[![License: MIT](https://img.shields.io/badge/License-MIT-green?style=for-the-badge)](LICENSE)

轻量、单文件、无第三方运行时依赖的 **Windows 原生安全防护工具**——自动发现 Wallpaper Engine 创意工坊目录（`431960`）与自定义目录中的可执行文件及危险脚本，通过 **NTFS 内核级拒绝执行 ACL + ETW 内核进程事件监控** 实现双层无驱动实时阻断。

</div>

---

## 界面预览

![Wallpaper Engine 可执行文件探测 主界面](docs/ui_preview.png)

---

## 核心特性

### 1. Steam 创意工坊自动探测与壁纸元数据映射
- 读取注册表 `HKCU\Software\Valve\Steam\SteamPath` 与 `HKLM\SOFTWARE\WOW6432Node\Valve\Steam\InstallPath` 定位 Steam 根目录；
- 解析 `steamapps\libraryfolders.vdf`（兼容新版与旧版 VDF 格式）并支持固定盘符兜底，自动匹配所有盘符下的 `steamapps\workshop\content\431960`；
- 解析每个壁纸目录下的 `project.json`，将纯数字壁纸 ID 映射为可读壁纸标题与类型（`web` / `scene` / `video` / `application`）；
- 支持通过 Win32 原生文件夹选择框（`IFileOpenDialog`）手动添加或移除任意监控目录，配置与日志统一持久化于 `%ProgramData%\WEExecGuard\`。

### 2. 多维度探测与数字签名校验
- **探测范围**：
  - **PE 二进制与驱动/模块**：`.exe`、`.dll`、`.com`、`.scr`、`.msi`、`.msp`、`.sys`、`.ocx`、`.cpl`、`.pif`
  - **Windows 脚本与高危入口**：`.bat`、`.cmd`、`.ps1`、`.psm1`、`.psd1`、`.vbs`、`.vbe`、`.wsf`、`.wsh`、`.hta`、`.jse`、`.vb`、`.lnk`、`.reg`、`.jar`
  - **伪装后缀 PE 识别**：对其他扩展名或无后缀文件校验文件头 `MZ` + `e_lfanew` -> `PE\0\0` 魔数，精准捕获改后缀伪装程序，穿透扫描隐藏/系统属性文件与文件符号链接（`mklink`）；
  - **零误报设计**：默认放行 Web 壁纸正常前端资源（`.js`、`.html`、`.css`、`.json`、图片、音视频及 `.pkg` 资源包），仅当其实际载荷为 PE 二进制时告警。
- **元数据提取**：流式计算 **SHA-256** 哈希，并调用 `WinVerifyTrust`（含 Windows Security Catalog `.cat` 回退与签名者名称提取）识别 **已签名 / 未签名 / 签名无效** 状态。

### 3. 双层无驱动原生实时拦截（v1.1.0 对抗加固）
1. **第一层：NTFS `Deny FILE_EXECUTE | FILE_READ_DATA` 事前内核级阻断与防外拷**
   - **目录继承模式（默认开启）**：在监控根目录写入 `Everyone` 的 `Deny FILE_EXECUTE (0x0020)`，标记 `OBJECT_INHERIT_ACE | INHERIT_ONLY_ACE`（**不包含 `CONTAINER_INHERIT_ACE`**），在 `CreateProcess` / `LoadLibrary` 映射镜像前由 Windows 内核直接返回 `ERROR_ACCESS_DENIED`（零时间窗口、开机桌面加载前即有效），同时完全不影响子目录打开、壁纸图片/视频读取及 Steam 更新/退订；
   - **文件级锁读防外拷（v1.1.0 新增，`deny_read_on_executables`）**：仅对已检出的未放行可执行文件/脚本追加 `Everyone Deny FILE_READ_DATA (0x0001)`，阻断中完整性进程通过 `ReadAllBytes`、`Copy-Item` 等方式将受控载荷读取外拷或作为内存注入数据源；同时保留 `DELETE` / `READ_CONTROL` / `WRITE_DAC`，并通过 `SeBackupPrivilege` + `FILE_FLAG_BACKUP_SEMANTICS` 保障本卫士无障碍扫描、哈希与隔离；
   - **单文件精准模式 & 显式放行**：支持切换单文件模式；对用户确认信任的文件写入显式 `Allow FILE_EXECUTE` 并清除 `Deny FILE_READ_DATA`，记录「路径 + SHA-256」，若日后更新或被篡改导致哈希变化，自动失效白名单并重新上锁告警。
2. **第二层：ETW 实时进程、脱管指纹追杀与无驱动 Process Hollowing 拦截**
   - 启动防护时自动启用 `SeDebugPrivilege`、`SeBackupPrivilege` 与 `SeRestorePrivilege`（非提权环境优雅降级），实时订阅 `Microsoft-Windows-Kernel-Process` 进程创建事件（配合启动进程快照与低开销轮询兜底）；
   - 读取进程完整镜像路径及 PEB `CommandLine`、`CurrentDirectory`，拦截目录内直接运行、文件外拷命令（`Copy-Item`/`copy`/`xcopy`/`robocopy`/`Move-Item`/`[IO.File]::Copy`/`ReadAllBytes`）及脚本/代理宿主（`cmd.exe`、`powershell.exe`、`pwsh.exe`、`wscript.exe`、`cscript.exe`、`mshta.exe`、`msiexec.exe`、`rundll32.exe`、`regsvr32.exe`、`forfiles.exe`、`certutil.exe`、`python.exe` 等）调用；
   - **全局脱管指纹追杀（v1.1.0 新增，`hash_chase_enabled`）**：在监控目录外启动新进程时，优先以 `O(1)` 匹配已追踪未放行文件大小与 `SHA-256`；对可写临时路径非系统 PE 进一步校验 PE 头 `(TimeDateStamp, SizeOfImage, AddressOfEntryPoint)` 与节原始数据区 `section_hash`（排除末尾 overlay），彻底拦截「外拷后向尾部追加字节改哈希」绕过（`EscapedCopyBlocked`）；
   - **无驱动 Process Hollowing 拦截（v1.1.0 新增，`hollowing_guard_enabled`）**：叠加启用 `Microsoft-Windows-Kernel-Audit-API-Calls` 订阅跨进程 `SetThreadContext` 与可疑高权限 `OpenProcess`，结合 `NtQueryInformationProcess(ProcessBasicInformation)` 与 `VirtualQueryEx` 检测宿主进程 `PEB.ImageBaseAddress` 是否被篡改为 `MEM_PRIVATE` 可执行内存区域并立即终结（`ProcessHollowingBlocked`）；
   - **抗混淆解析与非静默可观测终止（v1.1.0 F-04）**：规范化 `/`、`..`、8.3 短路径、`\\?\` / `\??\` / `\\.\` / `file:///`、PEB CWD 相对执行、内联 `cd` / `pushd` / `Set-Location`、`PATHEXT` 省略后缀、`^` / `` ` `` 转义、PowerShell `-EncodedCommand` 与 `::$DATA`；所有主动终结统一返回特征退出码 **`0xC0000022`（`STATUS_ACCESS_DENIED`）**，并同步写入 `block_log.json`、系统托盘告警及 **Windows Application 事件日志（来源 `WEExecGuard`）**。
3. **管理员级对抗加固：ACL 防篡改自愈与拆锁命令拦截**
   - **实时 ACL 自愈**：通过 `ReadDirectoryChangesW (FILE_NOTIFY_CHANGE_SECURITY)` 与 `500ms` 轻量后台巡检监测监控根目录与被锁文件 DACL；一旦外部进程或 Win32 API 剥离 `Deny FILE_EXECUTE`、`Deny FILE_READ_DATA`（`ReadLockHealed`）或注入显式非 `Everyone` `Allow FILE_EXECUTE`，立即自动置顶重锁、写入日志并发射高危告警气泡；内置自身操作抑制守卫，放行/隔离/删除/暂停防护绝不误触发死循环；
   - **拆锁命令拦截**：将 `icacls.exe`、`takeown.exe`、`cacls.exe`、`xcacls.exe`、`subinacl.exe` 及 PowerShell `Set-Acl` / `SetAccessControl` / `Get-Acl | Set-Acl` 管道等权限修改命令纳入监控；仅当目标指向监控目录自身或其内部文件时立即终结并告警，目录外与纯只读 `Get-Acl` 零误报。

### 4. 安全边界与威胁模型

为避免对用户态无驱动方案产生不切实际的安全预期，明确界定本工具的防护边界如下：

- **防护覆盖范围**：
  - 防护中/低完整性级别进程对监控目录（如创意工坊 `431960`）内可执行文件、伪装后缀 PE、符号链接与脚本的零点击/代理触发执行；
  - 阻断常规中完整性进程读取受控可执行载荷外拷到临时目录后运行（含末尾追加垃圾字节改变全文件 SHA-256 的变体）；
  - 拦截跨进程 `NtUnmapViewOfSection` + `VirtualAllocEx(MEM_PRIVATE)` + `SetThreadContext` 典型 Process Hollowing 内存镂空注入。
- **固有边界（不在用户态无驱动防护范围内）**：
  - **已持有本机管理员权限（High IL）的攻击者**：可在提权后直接强行结束用户态非 PPL（Protected Process Light）的 `we-exec-guard.exe` 进程再手动拆锁执行——这属于 Windows 用户态防护的固有权限边界，而非规则绕过；如需防管理员强杀，需配合带 EV 签名的内核 ELAM/Minifilter 驱动；
  - **未受监控进程内的同进程自反射加载 / 纯内存脚本解释**：在无内核驱动与无第三方进程 ACG 注入的前提下，本工具专注于“受监控目录落地可执行体与外拷/跨进程镂空链”，不对所有系统白名单或已运行合法进程实施全量内存行为插桩。

### 4. 隔离区、安全处置与开机自启
- **处置能力**：移至回收站（`SHFileOperationW`）、彻底删除（自动清理保护性 ACL 与只读/隐藏属性后安全删除）、隔离至 `%ProgramData%\WEExecGuard\Quarantine\`（改名 `.quar` 并施加 `Deny FILE_EXECUTE`，支持 SHA-256 校验一键无损恢复原路径）；
- **原生 Win32 UI 与系统托盘**：`Common Controls v6` + `PerMonitorV2` 高 DPI 缩放、双缓冲 8 列排序列表、右键菜单、隔离区与拦截日志独立对话框、`Shell_NotifyIconW` 托盘气泡告警、关闭最小化到托盘与单实例互斥唤醒；
- **Task Scheduler 计划任务自启**：注册 `\WallpaperEngineExecGuard`，配置 `LogonTrigger`（`Delay=PT0S` 登录 0 秒延迟）、`RunLevel=HighestAvailable`（无 UAC 弹窗）、`InteractiveToken`（确保托盘正常显示）、参数 `--minimized`、兼容电池运行且 `ExecutionTimeLimit=PT0S`。

---

## 质量与红蓝攻防验收亮点

本项目已通过独立 `verifier` 连续五轮红蓝攻防实测与全量回归验证：
- **单元测试**：`cargo test` **27 / 27** 全部通过，`cargo clippy --all-targets` 零错误；
- **第 1 轮（基础与探测）**：内嵌 `requireAdministrator` / `Common-Controls 6.0.0.0` / `PerMonitorV2` 清单与多尺寸（16/32/48/256px）盾牌图标；只读扫描精准识别 Steam `431960` 全部目标文件，正常壁纸资源零误报；
- **第 2–4 轮（静态规避、动态绕过与无害性）**：**68 / 68** 独立红队用例全胜，覆盖改后缀伪装 PE、大写/双重后缀、隐藏+系统属性、20 次 0ms TOCTOU 高速落地即执行零竞态阻断、40+ 路径/命令行混淆与内联切目录、真实进程查杀、隔离不可执行与 100% 哈希一致恢复；
- **第 5 轮（管理员级对抗专项）**：**32 / 32** 全部通过，覆盖 `SeDebugPrivilege`、`icacls`/`takeown`/PowerShell `Set-Acl` & `Get-Acl | Set-Acl` 拆锁命令拦截、外部 Win32 API 静默拆锁及注入显式 `Allow FILE_EXECUTE` 绕过后的秒级自动自愈重锁，以及监控目录外部命令零误报。

---

## 安装与使用

### 方式一：下载安装（推荐）
前往 [GitHub Releases](https://github.com/hZsFN/we-exec-guard/releases) 下载：
- **安装版**：`WE-Exec-Guard-1.1.0-setup.exe`（Windows 11 现代向导，支持自定义安装目录、桌面快捷方式与开机自启计划任务，卸载自动清理自启任务）
- **便携单文件版**：`we-exec-guard.exe`（免安装，双击提权即用）

### 命令行参数

| 参数 | 说明 |
| --- | --- |
| *(无参数)* | 启动原生主界面并驻留系统托盘（已有实例时自动唤醒） |
| `--minimized` | 静默启动直接最小化到系统托盘（计划任务自启默认使用） |
| `--autostart-on` | 静默注册 `\WallpaperEngineExecGuard` 开机自启计划任务 |
| `--autostart-off` | 静默卸载 `\WallpaperEngineExecGuard` 开机自启计划任务 |
| `--cli-scan` | 命令行只读探测并输出当前 431960 / 监控目录扫描结果 |
| `--smoke-test` | 运行内置轻量自检（伪装 PE 检测 + 窗口/托盘创建销毁） |

---

## 从源码构建

### 环境要求
- Windows 10 / 11 (x64)
- Rust 工具链（`1.85+`，`x86_64-pc-windows-msvc`）与 Windows 10/11 SDK（含 `rc.exe`）
- （可选）Inno Setup 6（用于打包安装程序）

### 构建步骤

```powershell
# 1. 运行全部单元测试（debug 模式自动使用 asInvoker 清单，非提权终端可直接运行）
cargo test

# 2. 静态检查
cargo clippy --all-targets

# 3. 编译 Release 单文件可执行程序（自动生成 assets/app.ico 并嵌入 requireAdministrator 清单）
cargo build --release
# 输出产物: target\release\we-exec-guard.exe

# 4. （可选）编译 Inno Setup 安装包
& "C:\Program Files (x86)\Inno Setup 6\ISCC.exe" "installer\we-exec-guard.iss"
# 输出产物: release\WE-Exec-Guard-1.1.0-setup.exe
```

---

## 开源许可

本项目基于 [MIT License](LICENSE) 开源。
