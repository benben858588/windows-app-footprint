# 隐私政策 / Privacy Policy

生效日期：2026-12-19　|　版本：1.0　|　适用范围：豆包插件 `windows-app-footprint`（软件驻留清理）及其 GitHub 仓库内脚本

## 1. 开发者与联系渠道

本插件由个人开发者发布（GitHub：`benben858588`，仓库内署名 "The windows-app-footprint authors"）。
问题与投诉请提 issue：<https://github.com/benben858588/windows-app-footprint/issues>

## 2. 本插件自身不联网、不收集、不上传

- 插件包内只有 Markdown 文档和 PowerShell 脚本，**不含任何服务端、不含远程 MCP 服务、不含统计埋点、不含第三方 SDK**，没有向开发者服务器回传数据的代码路径。
- 脚本的执行结果只在当前会话中展示给用户，或写入**用户自己电脑上**的临时目录（如 `%TEMP%\swaudit\`、`%TEMP%\swtest\`）。开发者不获得这些文件的副本，也无法访问。
- 需要删除的内容，日志只记录"删了什么、是否成功"，不记录文件正文。

## 3. 会在用户设备上读取什么

排查脚本按用户给定的关键字/目标，在本机**只读**读取以下位置，用于定位软件驻留点：

- 注册表：`HKCU` / `HKLM` / `HKCR` 下的自启项（`Run`、`RunOnce`）、卸载登记项、`App Paths`、文件关联与 URL 协议、`Classes\CLSID`、Shell 扩展、`RegisteredApplications`、`Client\StartMenuInternet`、`Microsoft\Tracing` 键
- 计划任务：`Get-ScheduledTask` 与 `TaskCache`（含只存在于 TaskCache 的隐式任务）
- 服务与进程：`Get-Service`、`Get-Process`、驱动存储 `pnputil /enum-drivers`
- 文件系统：安装目录、`%APPDATA%`、`%LOCALAPPDATA%`、`%ProgramData%` 中的**目录名与文件名、体积**，用于统计残留

**不读取**文档、照片、邮件、浏览器历史、聊天记录等个人文件的内容；不对 `Desktop`、`Documents` 等个人目录做内容扫描；不跨设备查找；不使用 `~/Downloads` 等无关目录兜底。

## 4. 会写入或删除什么

- 破坏性操作**必须由用户逐项提供明确目标**（进程名、服务名、计划任务名、注册表键、目录），并**不提供按关键字自动删除**的能力。
- 执行前强制 `-DryRun` 预览清单，用户确认后才真正删除。
- 涉及 `HKLM`、服务、计划任务、`TaskCache`、被 ACL 保护的目录时需要管理员权限；提权由用户在本机 UAC 上确认。
- 不自动执行第三方静默卸载器以外的删除；不抹除其他用户 profile；不处理内核驱动（只报告，删除交回厂商卸载器）。

## 5. 对话内容

本插件不额外上传文件。会话消息与 Agent 执行记录按豆包平台的隐私政策处理，详见豆包平台的相关条款；本插件不改变该处理方式。

## 6. 未成年人

本工具面向 Windows 系统运维与软件研发场景，不专门面向未成年人，不主动收集任何用户个人信息。是否需要按未成年人产品规则处理，由安装方按实际使用场景判断。

## 7. 政策变更

本文件随仓库更新，变更以 GitHub 上的最新版本及其提交时间为准；重大变更会在插件版本说明中标注。

---

## English summary

The plugin ships Markdown and PowerShell only: no backend, no remote MCP service, no analytics, no third-party SDK, and no code path that sends data to the author. Read-only audit touches autostart keys, uninstall entries, App Paths, file associations, CLSID/Shell extensions, scheduled tasks (including TaskCache-only entries), services, processes, driver store and the *names and sizes* of install/data folders. It does not read the contents of personal documents, mail, browser history or chat logs, does not scan `Desktop`/`Documents`, and does not look across devices. Every destructive action needs explicit, itemized targets from the user, is previewed with `-DryRun`, and requires the user's own UAC consent for elevation. Reports are written only to the user's `%TEMP%`.
