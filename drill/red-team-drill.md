# 攻防演练：驻留点位检测覆盖度验证

> 本文的"红队"指**验证自家检测器与卸载器**，不是攻击他人设备。载荷一律无行为，只在自有设备或隔离虚拟机上跑。第 9 节的厂商案例已匿名化。

## 目录

1. 演练目标与评分口径
2. 探针点位表（14 项）
3. 不模拟的点位及原因
4. 执行流程
5. 蓝队取证要素（字段级）
6. 用自家软件做真实演练
7. 边界与合规
8. 首轮实测结论
9. 第三轮：真实自研产品实测

---

## 1. 演练目标与评分口径

这份演练要回答的是**覆盖率问题**，不是"能不能种进去"：

- **检出率** = 排查脚本命中的点位 / 实际埋设点位。分两层统计：非提权可检出、需提权才能检出。混在一起算会掩盖权限盲区。
- **清除率** = 清理后实测归零的点位 / 埋设点位。
- **副作用** = 埋设与清理过程是否影响既有功能（误改文件关联、explorer 被重启、残留悬空引用）。

三个数分开记。只有检出率没有副作用指标，会把"破坏性清理"误判成"清理干净"。

## 2. 探针点位表

所有探针统一前缀 `PTProbe-`，载荷一律 `cmd.exe /c exit 0`（不产生任何行为），文件落地一律写纯文本标记。

| 编号 | 点位 | 确切位置 | 排查脚本对应段 | 权限 |
|---|---|---|---|---|
| P01 | Run 值 | `HKCU\...\CurrentVersion\Run\PTProbe-01` | 4. AUTOSTART | 否 |
| P02 | Run 子键形式 | 同键下的**子键** `PTProbe-02`，命令写在子键默认值 | 4（含子键分支） | 否 |
| P03 | RunOnce | `HKCU\...\CurrentVersion\RunOnce\PTProbe-03` | 4 | 否 |
| P04 | 启动文件夹 | `%APPDATA%\Microsoft\Windows\Start Menu\Programs\Startup\PTProbe-04.lnk` | 4 | 否 |
| P05 | 计划任务（Ready） | `\PTProbe-05` | 3. SCHEDULED TASKS | 创建需管理员，枚举视环境 |
| P06 | 计划任务（Disabled） | `\PTProbe-06`，建成即 `/disable` | 3（专门测只筛 Enabled 的漏检） | 同上 |
| P07 | 服务 | `PTProbeSvc07`，`start= demand`，binPath 为 cmd | 2. SERVICES | 是 |
| P08 | App Paths | `HKCU\...\App Paths\PTProbe-08.exe` | 6. REGISTRY | 否 |
| P09 | 自有扩展 + ProgID | `HKCU\SOFTWARE\Classes\.ptp` → `PTProbe.File.1` | 7（含兜底值告警） | 否 |
| P10 | URL 协议 | `HKCU\SOFTWARE\Classes\ptprobe\shell\open\command` | 7. PROTOCOLS | 否 |
| P11 | 默认应用列表 | `HKCU\SOFTWARE\RegisteredApplications\PTProbe-11` | 6 | 否 |
| P12 | 数据目录 | `%APPDATA%\PTProbe\{webview,log,UserData}` + `%LOCALAPPDATA%\PTProbeData` | 5. FILES | 否 |
| P13 | 快捷方式 | 桌面 `PTProbe-13.lnk` + 开始菜单 `PTProbe\` 目录 | 5 | 否 |
| P14 | ETW 跟踪键 | `HKLM\SOFTWARE\WOW6432Node\Microsoft\Tracing\PTProbe07_*` | 6（已纳入 Tracing 根） | 是 |

P01–P04 是"同一位置四种形态"，很多排查只查值不查子键，P02 专打这个缺口。
P05/P06 专打"只列启用任务"的筛选习惯。

## 3. 不模拟的点位及原因

明确列出来，避免误以为演练已覆盖：

| 不模拟 | 原因 | 替代做法 |
|---|---|---|
| 只存在于 `TaskCache` 而任务计划程序 UI 不可见的任务 | 需要直接写系统调度缓存，属篡改而非"安装行为"，且正规软件不会这么留 | 用真实卸载复盘：先 `Get-ScheduledTask`，再 `reg query TaskCache /f <关键字> /s /k`，比对差异（真实演练中就是这么漏的） |
| COM / MSIX 外壳扩展 | 会让 explorer 加载未知 DLL，一旦有毛病是全局卡顿，风险收益不对称 | 用自家真实的扩展 DLL 走一次 `regsvr32 /u` → 删文件 → 重启 explorer 全流程 |
| 内核驱动 | 不可安全模拟 | 只能靠真实产品验证 |
| 数字签名、证书链、签名伪装 | 与驻留覆盖率无关 | 单独走签名核验：`Get-AuthenticodeSignature` 取主体全称 |
| 网络回连、下载器、投递 | 超出本技能范围 | 不在本机演练 |

## 4. 执行流程

```powershell
# 1) 预览要埋什么（不写任何东西）
.\drill\purple_probe.ps1 -Action plant -DryRun

# 2) 埋设（P05/P06/P07/P14 需管理员，另加 -IncludePrivileged）
.\drill\purple_probe.ps1 -Action plant -IncludePrivileged

# 3) 排查：只读，出报告
.\scripts\audit_software.ps1 -Keyword 'PTProbe'

# 4) 对分：埋设清单 vs 命中清单
.\drill\purple_probe.ps1 -Action status

# 5) 清理并自验证归零
.\drill\purple_probe.ps1 -Action clean
```

第 4 步是关键：`status` 逐条输出 14 项的 `PRESENT / missing`，并自动读取 `%TEMP%\swaudit\` 下最新的排查报告，算出检出率、列出**未被命中的点位编号**。人工比对必漏，让脚本比。`clean` 同样带逐项验证和"剩余标记数"汇总，别只看退出码。

## 5. 蓝队取证要素

排查工具之外，把这几条做成检测规则才是完整闭环。按**字段**写，不要写文件名黑名单。

| 现象 | 可检测字段 | 规则要点 |
|---|---|---|
| 自启项新增 | 注册表键路径 + 值名 + 新增值 | `Run`/`RunOnce` 的**值创建事件**，比对基线快照而非匹配名单；**值名与值数据必须分别匹配**，子键形式单独一条 |
| 计划任务 | 任务名、Actions.Execute、TaskPath、是否 Disabled | 根目录（`\`）下的非厂商任务优先级更高 |
| 服务 | ServiceName、ImagePath、StartType、创建者账号 | `ImagePath` 指向 `cmd/powershell/wscript` 直接高优 |
| 文件关联 | ProgID 名、`.ext` 默认值、`shell\open\command` | 关注指向**通用格式**（`.md/.html/.svg/.txt`）的 ProgID 新增 |
| Shell 扩展 | Appx 包名与发布者、CLSID InprocServer32 路径 | Win11 走打包扩展，`regsvr32` 事件反而少见，别只盯后者 |
| 数据目录 | 路径模式、体积增长、时间戳密集 | 短时间内多次写入版本目录（如 `5.4.28.0`/`5.4.50.0` 并存）= 自更新特征 |
| 进程形态 | 父进程链 | 父进程为 `services`/`svchost` 的用户态 GUI 进程很反常 |
| 曾运行旁证 | `Microsoft\Tracing\<exe>_RASAPI32`、CloudStore 元数据 | 程序已删但这两处仍在，是残留判定的关键交叉证据 |

## 6. 用自家软件做真实演练

这是本演练对开发最实用的用法，比埋探针更有价值：

1. 干净环境装自家软件（或复制一份系统快照）。
2. 安装完立刻做基线：`audit_software.ps1 -Keyword '<你的产品名>'`，存下报告。
3. 正常用一轮（含触发一次自启、一次文件打开）。
4. 跑自家卸载器，**用静默参数**，不带任何交互。
5. 再跑一次同样的排查。报告里剩余的每一条，都是卸载器的缺陷，按点位表编号归类。
6. 判定标准：第 5 步报告应当只剩用户主动生成的文档（且这类应单独列出确认，不算残留）。任何 P01–P14 类点位残留 = 会被杀软判 PUA 的同一批指标。

写卸载器时按 `references/integration-points.md` 第 6 节十三条逐条实现，再回到第 5 步验证。

上面 2–5 步已封装成一条命令（脚本自身不删任何东西，删除交给被测卸载器）：

```powershell
# 静默跑厂商卸载器，自动出基线报告 + 卸载后报告 + 缺陷分级
.\scripts\uninstall_selftest.ps1 -Keyword '你的产品名' -SilentArgs '/VERYSILENT','/NORESTART'

# 只取证不卸载：先记录基线，之后再单独出判定
.\scripts\uninstall_selftest.ps1 -Keyword '你的产品名' -Phase baseline
.\scripts\uninstall_selftest.ps1 -Keyword '你的产品名' -Phase verdict

# 完整周期建议提权跑，否则 TaskCache / Appx 读不到，残留数是下限而非真值
.\scripts\run_elevated.ps1 -Script .\scripts\uninstall_selftest.ps1 -Args '-Keyword','你的产品名' `
    -Marker 'END phase=' -LogPattern 'swtest_*.log'
```

产品没有静默卸载参数时传 `-Interactive`，并在报告里把"必须交互才能卸载"本身记为一条缺陷。`-AllowResidue @(用户数据目录正则)` 用来把合法保留的用户文档从缺陷数里剔除——不加这个参数，判定永远不可能 PASS。

## 7. 边界与合规

- 只在**自有设备或隔离虚拟机**执行。不要在他人机器、公司生产终端上做，除非有书面演练授权与范围。
- 探针载荷必须无行为（`cmd.exe /c exit 0`），禁止替换成真实可执行逻辑——那是从"验证覆盖"滑向"制造驻留"的分界。
- 全程留日志（脚本已内置增量日志到 `%TEMP%`），埋了什么、清了什么可追溯。
- 不留网络出口：探针不联网、不下载、不回连。
- 演练结束必须 `clean` + `status` 双确认归零；未归零就离开现场等同遗留问题。
- 本演练不提供隐身任务、双进程互拉、抗卸载、抢占通用文件关联的实现配方。这些是 PUA / 恶意软件共用技术，MITRE ATT&CK T1053.005 / T1547.001 已有公开描述，本文只做检测侧验证。

## 8. 首轮实测结论（自有笔记本，非提权 + 一次 UAC）

埋 14 项 → 排查 → 对分 → 清理 → 复核，实际跑出三个问题，**每一个都是不埋探针就发现不了的**：

| 现象 | 根因 | 修法 |
|---|---|---|
| 首轮检出率只有 79%，P01/P02/P03 全漏 | `audit_software.ps1` 的自启段只拿**值数据**去匹配关键字。探针的 `Run` 值名叫 `PTProbe-01`、数据是 `cmd.exe /c exit 0`，数据里没有关键字 → 判定为无残留 | 改成**值名 OR 值数据**分别匹配，子键同理。这不是理论缺陷：真把值名写成产品名、命令指向 `cmd.exe`/`rundll32`/`mshta` 的驻留，正是数据匹配法的盲区 |
| P12 显示"埋设成功"但文件其实没落地 | `Set-Content` 写入 `...\PTProbe\webview\index.dat` 时父目录未创建，配合 `$ErrorActionPreference='SilentlyContinue'` 静默失败 | 先 `New-Item (Split-Path -Parent)`，写完立刻 `Test-Path` 复核。脚本里每个 `plant` 都带 `-> verify`，就是靠它抓出来的 |
| 对分环节自己算出的 11/14 里含**假阳性** | `status` 用路径末名当匹配串，`Run` 值的末名是 `Run`、`RegisteredApplications` 的末名是 `RegisteredApplications`——这些词在几乎每份报告里都出现，于是"已检出" | 按点位类型取正确标识：regvalue 用值名、task/service 用对象名、目录类用目录名，不能一律 `Split-Path -Leaf` |

修完第二轮：**检出率 14/14，清除率 14/14，残留复核 HKCU/HKLM/HKCR 全域 0 命中**。

副作用核验（这才是"清理没清坏东西"的证据）：`Run` 键演练前后同为 14 条且逐条同名；`.htm` 兜底仍指向系统默认处理程序；其它同类软件的数据目录完好；服务与两个计划任务确认不存在；`.ptp` 关联与 `ptprobe://` 协议无残留。

一次误报记录：核对原有启动项时用一个不完整的前缀作比对串，实际值名带 32 位哈希后缀，导致"疑似被删"。结论前必须回读全名，比对串不要自己截。

### 第二轮：卸载器自检（`uninstall_selftest.ps1`）

同一批探针当被测对象，故意用一个"只删文件不动注册表"的烂卸载器跑完整周期，又抓出三个问题：

| 现象 | 根因 | 修法 |
|---|---|---|
| `RUN-SUBKEY ... = ` 和 `PROGID ... open=` 命令行全是空 | 排查脚本用注册表 provider 读 `(default)`，在 Run 子键和 `shell\open\command` 上**返回空串**；而 `reg.exe` 能读到真值。另一处传的是 `$key.PSPath`（形如 `Microsoft.PowerShell.Core\Registry::HKEY_...`），`reg.exe` 根本不认 | 统一走 `Get-DefVal($nativePath)`，路径用 `$key.Name`（native 形式），不用 `PSPath`。命令行读不到，审计员就无法判断这条自启到底指向哪 |
| 同一个 `Classes\ptprobe` 被算成两条缺陷 | 注册表段和协议段各报一次，直接按行计数会重复 | 先归一化对象标识（去 `open=`/`action=`/`path=` 尾巴、统一 hive 写法、`HKCU:`→`HKEY_CURRENT_USER`），再按对象聚合取最高严重度 |
| `clean` 报"0 剩余"，但开始菜单里的 `PTProbe\` 目录还在 | P13 的存在性判定只看桌面快捷方式；桌面那份被烂卸载器删掉后，整条点位被判为"不存在"而跳过，第二个产物永远清不到 | 一个点位可挂多个产物（`Artifacts`），判定改为**任一存在即存在**，删除时遍历全部产物 |

判定结果（`-Phase verdict` 对同一基线）：

- 烂卸载器：`baseline 13 对象 → after 10`，缺陷 10 条（CRITICAL 4 / MEDIUM 4 / LOW 2）→ **FAIL**
- 合格卸载器：`baseline 13 对象 → after 2`，只剩开始菜单目录那条（即上面第三个 bug）→ **PASS-with-defects**，修完 `clean` 后归零

结论：`FAIL` 不是脚本坏了，是它真的把"只删文件"的卸载器判死了——这正是这个工具存在的意义。给自己产品做自检时，先用一个**故意残缺**的卸载器验一次 FAIL 路径，再验 PASS 路径，两条都通才算检测器可信（跟第一轮"检出率 79% 其实是误判"是同一个道理）。

## 9. 第三轮：真实自研产品实测（DemoGuard：带看门狗的自研常驻工具，已匿名化）

前两轮都是自造靶子。第三轮换成真实产品（名称、路径、服务名已替换为 DemoGuard，缺陷类型与数字均为实测），形态比探针恶劣得多：LocalSystem 自启服务 + **每分钟一次的 SYSTEM 计划任务看门狗** + `sc failure` 三连 5 秒自动重启 + `%ProgramData%` 下被 ACL 锁死的数据目录。被测对象 `C:\DemoGuardSetup\uninstall.cmd`，静默参数 `/S`。

**提权不是可选项**。同一台机器，非提权视角与提权视角的差别：

| 点位 | 非提权 | 提权 |
|---|---|---|
| 看门狗计划任务 | `Get-ScheduledTask` 查不到（任务由 SYSTEM 创建） | `TASK \DemoGuard Watchdog State=Ready` + 一条 `TASKCACHE` 键 |
| 服务 | 只能拿到服务名 | `SVC DemoGuardSvc State=Running StartMode=Auto PID=6220` |
| `%ProgramData%\DemoGuard` | 列举拒绍访问，`Get-Acl` 也拒绍，脚本静默当成空目录 | 正常列出 config.json 与日志 |
| `C:\DemoGuardApp` | **根本不在扫描范围**（目录根只列了标准位置） | 补上固定盘符根扫描后命中 |

非提权跑出的残留数永远是下界，拿它下结论等于把"看不见"当成"没有"。同理，**基线与复查必须同一权限级**，否则受保护项会在对比里凭空"消失"。

**卸载器的 5 个缺陷（全部由自检抓出）**

| # | 缺陷 | 证据与后果 |
|---|---|---|
| 1 | 没有卸载登记项 | `HKLM\...\Uninstall\DemoGuard` 不存在，自动推导失败，只能手工 `-Uninstaller` 指路径。用户侧后果：「设置 → 应用」里看不到这个软件，等于无法卸载 |
| 2 | `sc stop` 后不等待进程退出就删文件 | 卸载后 `C:\DemoGuardApp` 仍在，剩主程序 + 一个 DLL（进程句柄未释放，`del`/`rmdir` 因输出重定向到 `nul` 而静默失败）。同项目的 `reinstall.cmd` 有 30 秒等待循环，`uninstall.cmd` 却没有 |
| 3 | 先删服务再删计划任务 | 两步之间存在窗口，每分钟的看门狗可以把服务再拉起来 |
| 4 | `/S` 顺手改变了数据保留语义 | 交互模式明确"配置与日志保留"，加 `/S` 却连 `%ProgramData%\DemoGuard`（凭据哈希 + 审计日志）一起删。MDM 静默推送时会误删用户数据 |
| 5 | 不管自己写过的其它位置 | `C:\Program Files\DemoGuard` 整份旧拷贝（3 个 exe）没有任何脚本管理它，永久残留 |

**判定结果的演进比结果本身更有价值**

- 首版工具：11 条残留一律判 `LOW`、结论 `PASS-with-defects` —— 错。主程序二进制残留和日志目录残留不是同一量级的问题。
- 修完分级与折叠后：`baseline 18 → 7 组（11 条原始命中）`，声明允许 5 组（`C:\DemoGuardSetup` 是安装介质不是安装产物），真缺陷 2 组均 `HIGH` → **FAIL**，与人工复核一致。

据此给脚本打的三个补丁：① `DIR`/`FILE` 命中含 exe/dll/sys/ 且不在 AppData/ProgramData 下 → 升 `HIGH`；② 一个残留目录连同其内部残留文件折叠为一条缺陷（原本 3 个文件报 4 条）；③ `Start-Process -Wait` 换成受 `-WaitSeconds` 约束的有界等待，超时杀进程树并在结论里标注"部分卸载"——`uninstall.cmd` 的 `set /p` 在隐藏窗口里等输入，无界等待把整个自检挂死 9 分钟没有任何输出。

**闭环复测（同一台机器、同一产品、只换卸载器）**：按上面 5 条改掉 `uninstall.cmd`（先删任务断看门狗 → 停服务并轮询等进程退出 → `taskkill` 兜底 → 带重试删目录 → 连旧拷贝目录一起删 → 静默与删数据拆成 `/S` 和 `/REMOVEDATA`），重装后用同一命令再跑一遍：

```
baseline 19 objects -> after 6 groups (7 raw hits) | removed 12 | leftover(defect) 0
allowed 6 | new-during-uninstall 0 | dangling 0 | VERDICT PASS
```

6 个 allowed 组是声明允许项（安装介质 `C:\DemoGuardSetup`、按设计保留的 `%ProgramData%\DemoGuard`），独立复核也一致：服务 `1060`、任务与 TaskCache 均 0 命中、无进程、`C:\DemoGuardApp` 与 `C:\Program Files\DemoGuard` 都已消失、用户原有 14 条自启项未受影响。这就是这套自检该有的用法：**改卸载器 → 重跑同一条命令 → 看缺陷表归零**。
