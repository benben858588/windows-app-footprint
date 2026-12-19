# Windows 应用驻留点位全表

按"从哪里查 → 怎么确认 → 怎么清"组织。清理侧全部实测有效；开发侧在最后一节。

## 目录

1. 自启动类
2. 保活与复活类
3. 系统集成类
4. 文件与数据类
5. 缓存与痕迹类
6. 卸载器必须覆盖的点位
7. 开发侧：合规做法与反模式

---

## 1. 自启动类

| 点位 | 确切位置 | 确认方式 | 清理 |
|---|---|---|---|
| Run / RunOnce | `HKCU/HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run`（含 `WOW6432Node`） | 遍历 `GetValueNames()`，值内容匹配程序路径 | `reg delete "HKCU\...\Run" /v 名称 /f` |
| Run 的子键形式 | 同上，但配置写在**子键**里而非值里 | `Get-ChildItem $runKey`，读子键默认值 | 删子键 |
| 启动文件夹 | `%APPDATA%\Microsoft\Windows\Start Menu\Programs\Startup`、`%ProgramData%\...\Startup` | 列 `.lnk` | 删文件 |
| 服务 | `Win32_Service.PathName`；`StartMode=Auto` 即开机起 | `Get-CimInstance Win32_Service` | `Stop-Service` → `sc.exe delete` |
| 计划任务（可见） | `Get-ScheduledTask` | Actions.Execute 匹配 | `Unregister-ScheduledTask` |
| 计划任务（**隐身**） | `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache\Tree\<任务名>` | `reg query`，**读取本身就要管理员** | `schtasks /delete /tn 名称 /f`，再删 Tree 键 |
| 内核驱动 | `Win32_SystemDriver.PathName` | CIM 查询 | `sc delete`，可能需要重启才释放 |

> **隐身计划任务**是排查中真实出现过的一类：在 `Get-ScheduledTask` 里完全查不到，却在 TaskCache 里确实存在。只查前者的排查等于没查。

## 2. 保活与复活类

典型形态是一个服务 + 一个"哨兵"进程互相拉起，命名上常有规律：

| 观察到的名字 | 自称产品名 | 角色 |
|---|---|---|
| `XxxSeeder.exe` | 服务程序 | 服务宿主，父进程是 `services` |
| `XxxSentinel.exe` | 常驻程序 | 由 `svchost` 拉起的哨兵 |
| `XxxPulse.exe` | 辅助程序 | 心跳/上报 |
| `Xxxsvc.exe` / `Xxxsvr.exe` | — | 主程序的服务与本地 RPC，删了会复活 |

排查方法：查父进程链（`Win32_Process.ParentProcessId`）。父进程是 `services`/`svchost` 说明由服务托管，杀进程没用，必须**先停服务再杀进程**，顺序反了会被重新拉起。

辅助信号：数据目录里出现 `run_mechanism`、`bkinfo` 之类目录，或安装目录里版本号子目录有多个且时间戳是当天——说明它在后台自更新，边删边写。

## 3. 系统集成类

| 点位 | 位置 | 风险 |
|---|---|---|
| App Paths | `...\CurrentVersion\App Paths\<exe名>` | 删掉程序后留空壳，`where` 仍能命中 |
| ProgID / 文件类 | `HKCU\SOFTWARE\Classes\<App>.<ext>` | 抢文件类型 |
| 扩展名兜底值 | `HKCU\SOFTWARE\Classes\.html` 等的默认值 | **删 ProgID 前必须先改这里**，否则双击网页文件打不开。真实打开顺序是 `UserChoice` → 兜底值，所以兜底值平时看不见效果，删了才暴露 |
| UserChoice | `HKCU\SOFTWARE\Microsoft\Windows\Shell\Associations\UrlAssociations\http\UserChoice` | 受哈希保护，不能直接改，只能让用户在设置里换 |
| URL 协议 | `HKCU\SOFTWARE\Classes\<scheme>\shell\open\command` | 深链劫持 |
| StartMenuInternet | `HKCU/HKLM\SOFTWARE\Clients\StartMenuInternet\<app>` | 浏览器注册；父键的默认值也要一起改，否则"默认应用"里留名 |
| RegisteredApplications | `HKCU\SOFTWARE\RegisteredApplications` | 「默认应用」设置页列表项 |
| Shell Extensions Approved | `HKLM\...\Shell Extensions\Approved` | 右键菜单 |
| CLSID InprocServer32 | `HKLM\SOFTWARE\Classes\CLSID\{...}` | 经典 COM 扩展，用 `regsvr32 /u` 注销 |
| MSIX 打包扩展 | `Get-AppxPackage -AllUsers`；Win11 右键菜单扩展**必须**打包成 MSIX | `Remove-AppxPackage`。`regsvr32 /u` 对它无效 |
| BHO | `HKLM\...\Explorer\Browser Helper Objects` | IE 内核遗留 |
| ETW 跟踪 | `HKLM\SOFTWARE\WOW6432Node\Microsoft\Tracing\<exe>_RASAPI32 / _RASMANCS` | 无害但必留，是程序曾运行的旁证 |

## 4. 文件与数据类

- `%APPDATA%\<app>` 与 `%APPDATA%\<app>Data`：主目录常是"版本目录 + 安装包 + user_data"三段式，会同时保留 2–3 个历史版本。
- `%LOCALAPPDATA%\<app>`、`%ProgramData%\<app>`、`C:\Program Files (x86)\<app>`，以及自研与小厂常用的 `C:\<app>` 根目录安装点。
- 浏览器类还有 `%APPDATA%\<browserDir>\Application`（程序）与 `User Data`（书签/密码）分离，卸载器删前者、留后者是常态。
- `webview` / `cef` 子目录动辄 50 MB 以上，是体积大头。
- 临时目录：`%TEMP%` 下 `xxx_tmp`、`xxx_setup_*`。
- **区分归属再动手**：例如 `%LOCALAPPDATA%\MindTray` 字面上像某个绘图软件，实际是另一厂商脑图产品的托盘目录。同类还有 `%USERPROFILE%\.android`（ADB 凭据，属用户开发环境，不是某个 App 的）。

## 5. 缓存与痕迹类

| 位置 | 内容 | 处理 |
|---|---|---|
| `HKCU\...\CloudStore\Store\DefaultAccount\{Cloud,Current}\...\windows.data.apps.appmetadata$appmetadatalist\...$<app>` | 开始菜单/设置里的应用元数据缓存 | 可直接删，Shell 可能重写一次，删两次即止 |
| 图标缓存 | 快捷方式消失后图标残留 | 重启 explorer 或 `ie4uinit.exe -show` |
| 驱动存储 | `pnputil /enum-drivers` | **GUID 和版本号会造成假阳性**（实测关键字正好命中了某音频驱动 GUID 里的一段十六进制），必须回读 Published Name / Provider Name 判断 |

## 6. 卸载器必须覆盖的点位

写卸载器时逐条对照，漏一条就会被判残留：

1. 停止并删除服务（含 `sc delete`，不是只 Stop）
2. 杀干净哨兵与心跳进程，且要处理互相拉起
3. 删除计划任务，含只存在于 TaskCache 的项
4. `Remove-AppxPackage` 注销打包扩展；经典 COM 用 `regsvr32 /u`
5. 删 ProgID 前，先把指向它的扩展名兜底值改回系统/用户当前默认
6. 删 `App Paths`、`RegisteredApplications`、`Clients\StartMenuInternet`（含父键默认值）
7. 删 Shell 扩展后必须重启 explorer，否则 DLL 被占用删不掉
8. 删卸载登记项、Tracing 键、CloudStore 缓存
9. 自删程序目录（需要 `takeown`/`icacls` 时提前申请）
10. **自测**：`scripts/uninstall_selftest.ps1 -Keyword '<产品名>' -SilentArgs '<静默参数>'`，它只负责取证，删除动作交给被测卸载器本身
11. **点位与产物是一对多**：一个"开始菜单项"可能同时有桌面快捷方式 + 开始菜单目录，一个"数据目录"可能散落 Roaming/Local 两处。卸载器若只按主路径判断"存在才删"，主产物被上一轮删掉后，剩下的产物永远清不到（实测就漏了开始菜单目录）。正确写法是维护产物清单，逐个尝试删除后再逐个复核
12. **注册卸载项**：`HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\<AppId>` 写 `DisplayName` / `DisplayVersion` / `Publisher` / `UninstallString` / `QuietUninstallString`。漏了这条，用户在「设置 → 应用」里根本看不到软件，自动化也找不到卸载入口（真实产品实测第一条缺陷）
13. **`sc stop` 之后必须等进程真退出再删文件**：服务停止是异步的，直接 `del`/`rmdir` 会因句柄未释放而失败，而把输出重定向到 `nul` 会让失败彻底静默。正确顺序是删计划任务（断掉看门狗）→ 停服务 → 轮询等待进程消失 → 删服务 → 带重试地删目录；仍失败就报警告，**不要**用 `reg add PendingFileRenameOperations` 兜底，那会整值覆盖系统已排队的挂起删除

第 10 条是唯一能防止前面各条写漏的手段——清单靠人记，一定漏。脚本会给出三类结论：

- **缺陷分级**（CRITICAL = 自启/服务/任务残留，HIGH = 程序本体与 Shell 扩展残留，MEDIUM = 卸载登记项/协议，LOW = 数据文件）
- **悬空引用**：`Run` 项、服务 `ImagePath`、计划任务动作、`.lnk` 目标已不存在，却仍注册着。这类比"多留一个空目录"严重得多，每次登录都会失败一次，也是 EDR 最典型的 PUA 判据
- **卸载过程新写出来的东西**：正常卸载器不该在卸载时新增注册表键或文件（日志、Tracing 缓存除外，可在报告里人工排除）

判定为 FAIL 时按点位编号回查第 1–4 节，比对着改卸载器，改完重跑同一命令。

## 7. 开发侧：合规做法与反模式

**该用的正规机制**

- 开机启动：优先"用户显式勾选 + 写 Run 值"，并在设置面板里提供关闭开关；企业软件用 GPO/Intune 部署而非自我注册。
- 后台常驻：做成正式服务，`StartMode=Manual` 优于 `Auto`，且必须能在服务管理器里被正常卸载。
- 文件类型：只注册自有格式（`.dmind` 这种），不要抢 `.md`/`.html`/`.svg` 等通用格式；让用户通过「默认应用」设置主动选择。
- 右键菜单：Win11 走打包的 MSIX COM 扩展，同时提供禁用开关。
- 更新：更新程序要可关闭、可回滚，不要把自更新写进用户数据目录。
- 卸载：提供静默卸载参数（`/S` 或 `--uninstall --force-uninstall`），不弹挽留、不捆绑安装。

**反模式（会被判定为 PUA / 流氓行为）**

以下做法在国产桌面软件里常见，但代价明确：Windows Defender 的 PUA 拦截、企业 EDR 告警、微软应用商店与信创审查不通过、被安全媒体点名，以及用户重装系统的口碑损失。不要为了"删不掉"去实现它们：

- 让计划任务只存在于 TaskCache，逃避任务计划程序 UI
- 双进程互拉、服务托管哨兵，制造"杀不掉"
- 抢占通用文件类型的兜底关联
- 监听文件系统，在用户产出 `.md`/文档时弹"收到文件，快速打开"式引流卡片
- 卸载器只删程序不删数据，或反过来在卸载时捆绑安装别的产品
- 在 `Run` 里用 `_Disabled_日期` 这类改名伪装成已被用户关闭的项
- 让静默参数同时改变数据保留语义：`/S` 应当只表示"不弹窗"，不该顺手删掉用户配置与日志。真实后果是运维用 MDM 静默推送卸载时误删凭据哈希与审计记录（真实产品实测第 4 条）。删数据要单独一个 `/REMOVEDATA`
- 卸载器只清理自己"当前版本"写的位置，不管历史上或旁路写入的位置（手工拷到 `C:\Program Files\Xxx` 的那份没人删）。安装脚本写过的每一个路径都必须出现在卸载脚本里
