# 软件驻留清理 · windows-app-footprint

彻底清除 Windows 软件卸载后的驻留与残留，并能量化验证一个卸载器卸得干不干净。
纯 PowerShell，零第三方依赖，只读排查与破坏性清除严格分离。

**Windows only · PowerShell 5.1 / 7 · 无安装步骤 · MIT**

仓库：<https://github.com/benben858588/windows-app-footprint>

English version: [README.en.md](README.en.md)

---

**直接下载（不用 clone）**：[Releases v1.1](https://github.com/benben858588/windows-app-footprint/releases/tag/v1.1)

- `windows-app-footprint_user_v1.1.zip`（11 个文件）——只想把某个软件从自己电脑上清干净，下这个就够；
- `windows-app-footprint_v1.1.zip`（13 个文件）——你在做带常驻/自启的产品，需要卸载器自检脚本与攻防演练方法，下这个；探针本体在独立仓库 [windows-persistence-drill](https://github.com/benben858588/windows-persistence-drill)。

## 适不适合你？先看这个

**适合，如果你：**

- 卸载过某个软件，但它还在开机自启、还在弹窗、目录和注册表项还在 —— 用 `audit_software.ps1` 查，用 `remove_software_elevated.ps1` 清。
- 桌面上出现一个关不掉的弹窗，不知道是哪个程序干的 —— `find_window_owner.ps1` 直接从窗口标题反查宿主进程和 exe 路径。
- 你自己写 Windows 客户端（尤其是带服务、自启、自动更新的），想知道卸载器会不会被判为 PUA / 流氓软件 —— `uninstall_selftest.ps1` 跑一遍给出 `PASS / FAIL` 和缺陷清单。
- 你是 IT/运维，需要判断"这台机器上装的 X 到底写了多少东西"，或者要批量卸载后验证是否干净。
- 你是蓝队/安全研发，需要验证自家 EDR、清理工具能不能抓到真实驻留点位 —— 用独立仓库 [windows-persistence-drill](https://github.com/benben858588/windows-persistence-drill)（进阶，需管理员）。

**不适合，如果你：**

- 用的是 macOS / Linux（不适用，本包只针对 Windows 驻留机制）。
- 想找一个"一键卸载任意软件"的图形界面工具（这里是脚本，需要你在 PowerShell 里敲命令，且删除类操作要先看懂 `-DryRun` 输出）。
- 指望它自动判断"这个残留该不该删"——同名邻接软件、共享运行库、用户数据都可能被关键字命中，**归属判断必须人工确认**，脚本只提供证据。
- 需要删内核驱动：能检出并报告，删除请走厂商官方卸载流程。

---

## 目录结构

```
windows-app-footprint/
├── SKILL.md                     主流程（给 AI Agent 读的技能定义，人也能照着做）
├── README.md                    本文件
├── LICENSE                      MIT
├── agents/doubao.yaml           技能元数据（显示名、触发描述）
├── scripts/                     日常使用
│   ├── find_window_owner.ps1        弹窗 → 宿主进程与 exe（只读）
│   ├── audit_software.ps1           全域驻留排查，输出分类报告（只读）
│   ├── remove_software_elevated.ps1 按固定顺序清除（破坏性，支持 -DryRun）
│   ├── run_elevated.ps1             先校验语法再提权发起，避免"点了 UAC 但没跑"
│   └── uninstall_selftest.ps1       卸载器自检：基线→跑厂商卸载器→复查→判分
└── references/
    ├── integration-points.md    驻留点位全表 + 卸载器 13 条自检清单 + 合规做法与反模式
    └── powershell-traps.md      17 条实测 PowerShell 陷阱与正确写法
```

## 快速上手

```powershell
# 1) 先只读排查（不需要管理员，不改任何东西）
.\scripts\audit_software.ps1 -Keyword 'notepad++' -Deep

# 2) 查清一个可疑弹窗是谁干的（弹窗还开着时最准）
.\scripts\find_window_owner.ps1 -Title '弹窗标题片段'

# 3) 确认后清除 —— 一定先干跑，看命中的是不是目标
.\scripts\remove_software_elevated.ps1 -DryRun -ProcessName 'foo' -Service 'FooSvc' `
    -RegKey 'HKCU\SOFTWARE\Foo' -Dir 'C:\Program Files (x86)\Foo'
.\scripts\remove_software_elevated.ps1 -ProcessName 'foo' -Service 'FooSvc' `
    -RegKey 'HKCU\SOFTWARE\Foo' -Dir 'C:\Program Files (x86)\Foo'

# 4) 测你自己的卸载器（只取证，删除动作交给被测卸载器本身）
.\scripts\uninstall_selftest.ps1 -Keyword 'MyApp' -SilentArgs '/VERYSILENT','/NORESTART'
```

清除类操作涉及 `HKLM`、服务、计划任务，需要管理员权限：用 `run_elevated.ps1` 发起，它会先做语法校验再请求 UAC，并等你指定的日志完成标记。

## 为什么删不干净：驻留点位一览

一个"已卸载"的软件可能同时留下这些东西，本包的排查覆盖其中 9 类：

| 点位 | 说明 |
|---|---|
| 开机自启 | `Run` / `RunOnce` / **Run 子键的默认值**（很多工具只查前两个，漏） / 启动文件夹快捷方式 |
| 服务与哨兵 | `Auto` 服务、`sc failure` 自动重启、双进程互拉 |
| 计划任务 | 任务计划程序 UI 可见的，**以及只存在于 `TaskCache` 的隐式任务**（UI 里看不到） |
| Shell 扩展 | 注册式 COM 扩展、Win11 的 MSIX 打包扩展（需 `-AllUsers` + 管理员） |
| 文件关联 | 自有 ProgID、被抢走的通用格式兜底值（`.html`/`.svg` 这类）、URL 协议处理 |
| 注册表集成点 | `App Paths`、`RegisteredApplications`、`Clients\StartMenuInternet`、卸载登记项 |
| 数据目录 | `%APPDATA%` / `%LOCALAPPDATA%` / `%ProgramData%`，**以及 `C:\FooApp` 这类自定义安装根** |
| 缓存与元数据 | 图标缓存、`Microsoft\Tracing` 键、`CloudStore` 默认应用记录 |
| 驱动 | `pnputil` 驱动仓库（只报告，不自动删） |

卸载器自检在此基础上给出三类结论：**缺陷分级**（CRITICAL = 自启/服务/任务残留；HIGH = 程序本体或 Shell 扩展残留；MEDIUM = 登记项/协议未清；LOW = 数据与快捷方式）、**悬空引用**（注册项还在但目标文件已删——每次登录失败一次，也是 EDR 判 PUA 最典型的依据）、**卸载期间反而新写出来的东西**。

## 实测过的效果

- 清掉三款国产桌面套件（浏览器 + 屏保 + 手机助手）：服务、哨兵、只存在于 `TaskCache` 的隐式任务、MSIX 拖拽扩展、被劫持的 `.htm` 兜底关联全部归零，回收约 1.5 GB，全程未影响同厂商的其它软件与用户原有 14 条自启项。
- 清掉一款脑图工具后，其"收到文件快速打开"引流弹窗与云盘驻留彻底消失。
- 对一款自研常驻管控工具做卸载器自检：判 `FAIL`（卸载器 `exit code 0` 却把服务主程序留在盘上，且不写卸载登记项）。按缺陷清单修完卸载器重跑同一条命令 → `PASS`，`baseline 19 → 6 组，缺陷 0`。
- 攻防演练（独立仓库 `windows-persistence-drill`）：14 个真实驻留点位埋设 → 检测 → 清除全周期跑通，检出率 14/14、清除率 14/14、结束后全域 0 命中、无副作用。

## 权限与限制

- **需要管理员**才能看到的点位：`TaskCache` 隐式任务、服务、`HKLM` 写入、被 ACL 锁死的 `%ProgramData%` 子目录、打包 Shell 扩展。非提权跑出的残留数永远是**下界**——"看不见"不等于"没有"。
- 做卸载器自检时，**基线与复查必须在同一权限级**，否则受保护点位会在差异对比里凭空"消失"，得出假 PASS。
- 单次全域审计约 2–5 分钟，建议后台运行。
- 关键字匹配存在假阳性（GUID / 版本号子串、同名目录），动手删之前必须回读 `Published Name` / `Provider Name` 并看目录结构判定归属。
- 不做内核驱动删除、不逐户清理多用户 profile、不保证"删了不复活"（云端下发或自修复的产品需先断网）。

## 安全与合规声明（转发请保留）

1. 所有删除动作都必须**显式传参**，不提供"按关键字自动删"的捷径；`-DryRun` 先行是文档主路径。误删风险由使用者承担，请先备份或建还原点。
2. 演练探针 `purple_probe.ps1`（独立仓库 [windows-persistence-drill](https://github.com/benben858588/windows-persistence-drill)）会在注册表和文件系统埋设标记（含 `HKLM` 服务与计划任务，需管理员）。设计约束是硬性的：载荷一律 `cmd.exe /c exit 0`（不联网、无副作用）、所有对象统一 `PTProbe-` 前缀、`-DryRun` 预览、`clean` 与 `status` 双确认归零。**只允许在自有设备或隔离虚拟机上运行。**
3. 本包只提供**检测、验证与清除**能力，不提供实现流氓行为的方法：不写隐身计划任务配方、不做双进程互拉、不做抗卸载、不抢通用文件关联。相关反模式仅作为"为什么会被判 PUA"的说明出现在 `references/integration-points.md`。

## 作为技能装载（可选）

包结构本身就是 Agent 技能格式。把整个目录放进 AI 工作区的技能目录（例如 `.user_skills\`）即可被识别：`SKILL.md` 的 frontmatter 定义触发场景，`agents/doubao.yaml` 提供显示名与默认提示语。之后直接说"彻底卸载某软件 / 查残留 / 测我的卸载器"就会命中。

## 许可

MIT。作者署名可按需替换 `LICENSE` 中的 copyright 行。