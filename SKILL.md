---
name: windows-app-footprint
description: 排查并彻底清除 Windows 桌面软件的驻留与残留（开机自启、服务、哨兵进程、计划任务含只存在于 TaskCache 的隐式任务、Shell 扩展与 MSIX 包、文件关联、注册表、数据目录、图标与元数据缓存），也可用于开发 Windows 软件时设计安装/自启/自更新逻辑并量化自检卸载是否干净，以及做攻防演练——埋设无害探针验证检测覆盖度与卸载残留率。当用户要求"彻底删除或卸载某软件""清理残留""删不掉""开机自己又启动""查这个弹窗是什么程序产生的""弹窗关不掉""写卸载器""测我的卸载器""卸载后还有残留""判断是不是流氓软件或 PUA""红队视角""攻防演练""检测覆盖率/漏检分析"时使用。仅适用 Windows；只读排查与破坏性清除严格分离。
metadata:
  display_name: 软件驻留清理
  display_description: 排查并彻底清除 Windows 软件的自启、服务、计划任务、Shell 扩展等驻留与残留；也可自检卸载器是否干净、做攻防演练验证检测覆盖度。
---

# Windows 应用驻留排查与彻底清除

## 选路径

- **只想知道"这是什么程序 / 还有没有残留"** → 阶段 0–1，全程只读，无需用户确认。
- **要删除** → 走完 0–5，破坏性动作前列清单确认。
- **在开发自己的 Windows 软件** → 直接读 `references/integration-points.md` 第 6–7 节（卸载器点位自检表、合规做法与反模式）。要**量化**卸载干净度就用 `scripts/uninstall_selftest.ps1`：它只取证，调用厂商自己的静默卸载器，再输出缺陷分级与悬空引用清单。
- **攻防演练 / 检测覆盖度验证 / 卸载残留率** → 读 `red-team-drill.md`，用 `purple_probe.ps1` 埋无害探针并自动算检出率与清除率。注意其第 3 节列出的"不模拟点位"：隐身计划任务、COM 扩展、内核驱动不在演练范围内，理由与替代验证方式已写明。

## 阶段 0：先定性

弹窗窗口还开着时，枚举窗口直接拿宿主进程，比任何文件搜索都准：

```powershell
.\scripts\find_window_owner.ps1 -Title '弹窗标题片段'
```

窗口已关就跳过，改用注册表卸载项、`App Paths`、`Microsoft\Tracing` 键反查身份与厂商签名（`Get-AuthenticodeSignature` 能给出公司全称和统一社会信用代码，是判归属的硬证据）。

## 阶段 1：全域排查（只读）

```powershell
.\scripts\audit_software.ps1 -Keyword '程序名或正则'      # 9 类命中
.\scripts\audit_software.ps1 -Keyword 'xxx' -Deep        # 追加 CLSID 与全巢扫描
```

报告落 `%TEMP%\swaudit\`。四类必须注意的命中：

| 类别 | 陷阱 |
|---|---|
| 计划任务 | 同时查 `Get-ScheduledTask` 与 `TaskCache`；后者不提权连读都拒绍 |
| 驱动 | `pnputil` 子串匹配假阳性极高，回读 `Provider Name` 才算数 |
| 文件关联 | 分清真实关联（UserChoice）与兜底默认值；删 ProgID 前必须先改兜底 |
| 目录归属 | 名字像不代表是它的（同族产品共用相近目录名），看子目录结构判定 |
| 自定义安装根 | 小厂与自研工具爱装 `C:\FooApp`，正是服务 `binPath` 常指处；只扫 Program Files/AppData 会整体漏掉。提权才能看到 `TaskCache` 任务与 ACL 锁死的 `ProgramData` 目录 |

## 阶段 2：定顺序

**顺序错会复活或死锁**：停服务 → 杀进程 → 删计划任务 → 注销扩展 → 改关联兜底 → 删注册表 → 删文件。依据见 `references/powershell-traps.md` 第 9 条。

## 阶段 3：预览后执行

```powershell
.\scripts\remove_software_elevated.ps1 -DryRun -ProcessName 'xxx' -Service 'XxxSvr' `
    -RegKey 'HKCU\SOFTWARE\Xxx' -Dir 'C:\Program Files (x86)\Xxx'

.\scripts\run_elevated.ps1 -Script .\remove_software_elevated.ps1 -Marker 'done'
```

`-DryRun` 先看，确认命中的确是目标。必须用 `run_elevated.ps1` 发起提权：它先做语法校验，避免"UAC 点了、脚本一行没跑、日志为空"这种最难排查的失败。

`-RestartExplorer` 仅在残留文件被 explorer 加载时启用（典型是 Shell 扩展 DLL，`regsvr32 /u` 后句柄仍在）。这会关掉用户已打开的文件夹窗口，**执行前必须明确告知**。

## 阶段 4：复核

逐项实测，不得凭"脚本没报错"下结论：

```powershell
foreach($r in 'HKCU','HKLM','HKCR'){ cmd /c ('reg query {0} /f "关键字" /s /k 2>nul' -f $r) }
```

再核对目录、进程、服务、`Get-AppxPackage -AllUsers`、快捷方式数量，以及**被误删风险的邻接软件是否完好**（同厂商或同类工具最容易连带受害，务必显式验证）。

报告必须含：删了什么、回收多少、哪些点位本来就没有、有无提权被拒项、是否动过 explorer、刻意保留了什么及原因。

## 阶段 5：漏网就补，并交代原因

第一轮总有残留。区分是**权限不足**还是**脚本自身缺陷**（漏冒号的注册表路径是真实翻车点），直接说明，不要默默重试。

## 硬性规则

1. 删除前列清单确认；用户已就同一目标明确授权时不必逐条再问。
2. **先修关联再删类**，否则用户双击网页/文档会打不开。
3. 目录内混入的第三方签名文件（某工具目录里捆绑的第三方 SDK），删除前说明它只是被捆绑、不代表独立安装，且不影响其它软件。
4. 用户自有开发凭据（`.android` 的 adbkey/keystore、SSH、IDE 配置）一律不碰，即使时间戳可疑。
5. 承认返工：哪轮漏了、为什么漏。
6. 脚本内注释与输出用英文，规避 Windows PowerShell 5.1 读无 BOM UTF-8 的乱码；文档用中文。
7. **报告里出现空值或"未命中"，先怀疑读取方式再下结论**：provider 读 `(default)` 会返回空串，`PSPath` 传给 `reg.exe` 不认，只匹配值数据会漏掉值名特征。见 `references/powershell-traps.md` 第 10–12 条；同理被 ACL 拒的文件在 PS7 里会读成 0 字节（第 16 条），别当成数据被清空。

## 攻防演练分支（进阶，需管理员，见 `windows-persistence-drill`）

> Probe and method doc live in a separate repo: https://github.com/benben858588/windows-persistence-drill (clone it, then run purple_probe.ps1 from that folder).

验证"排查能不能全抓到、卸载能不能全归零"，而不是练习怎么藏：

```powershell
.\purple_probe.ps1 -Action plant -DryRun          # 先看埋什么
.\purple_probe.ps1 -Action plant                  # 埋 14 个 PTProbe 标记
.\scripts\audit_software.ps1 -Keyword 'PTProbe'           # 只读排查
.\purple_probe.ps1 -Action status                 # 自动算检出率并列出漏检编号
.\purple_probe.ps1 -Action clean                  # 清理并自验证归零
```

评分三项分开记：检出率（分权限层）、清除率、副作用。`status` 会自动比对最新排查报告，把未被命中的点位编号列出来——人工比对必漏。

自家软件的真实演练更值得做：装完取基线 → 正常用一轮 → 跑静默卸载 → 再排查，剩余每条都是卸载器缺陷。步骤见 `red-team-drill.md` 第 6 节。

## 卸载器自检分支

量化"卸载得干不干净"。脚本自己绝不删东西，唯一的破坏性动作是调用被测产品**自己的**卸载器：

```powershell
.\scripts\uninstall_selftest.ps1 -Keyword 'MyApp' -SilentArgs '/VERYSILENT','/NORESTART'   # 基线→卸载→复查一条龙
.\scripts\uninstall_selftest.ps1 -Keyword 'MyApp' -Phase baseline    # 刚装完取基线（缓存 <kw>.baseline.txt）
.\scripts\uninstall_selftest.ps1 -Keyword 'MyApp' -Phase verdict      # 事后随时复查，自动取最新报告对比
```

三类结论：**缺陷分级**（CRITICAL/HIGH/MEDIUM/LOW，按注册对象聚合去重）、**悬空引用**（注册项还在但目标 exe 已删——EDR 判 PUA 的典型依据）、**卸载期间新写出来的东西**。判定 `FAIL` 时直接看 `<kw>_<ts>.verdict.md` 的缺陷表。

常用开关：`-Deep` 追加 CLSID 扫描；`-Interactive` 允许厂商 UI 弹出；`-AllowResidue '片段'` 声明允许保留项（共享运行库等）；`-Uninstaller` 指定卸载器路径（默认从注册表卸载项推导）。要覆盖 HKLM / 服务 / 计划任务须提权跑，单次审计 2–5 分钟，必须后台执行：

```powershell
.\scripts\run_elevated.ps1 -Script .\scripts\uninstall_selftest.ps1 -Marker 'END phase=verdict' `
    -LogPattern 'swtest_*.log' -LogDir "$env:TEMP\swtest" -WaitSeconds 900 `
    -Args @('-Keyword','MyApp','-Phase','all','-SilentArgs','/S','-OutDir',"$env:TEMP\swtest")
```

两个坑实测踩过：`-Marker` 用 `END phase=` 会在基线阶段就误判完成，写 `END phase=verdict`；`-LogDir` 不指到子目录，等待器扫不到日志，跑成功也报"无日志"。另外**基线与复查必须同一权限级**，否则受保护点位会在对比里凭空消失；给不出静默参数时用 `-Interactive`，不然厂商脚本的 `set /p` 会在隐藏窗口里把自检挂死。

先用一个**故意残缺**的卸载器验 FAIL 路径，再验 PASS 路径，两条都通才说明这套判定可信。

## 资源

- `scripts/find_window_owner.ps1` — 由弹窗标题反查宿主进程与 exe
- `scripts/audit_software.ps1` — 只读全域排查，输出分类报告
- `scripts/remove_software_elevated.ps1` — 按序清除，支持 `-DryRun`、增量日志、explorer 占用重试
- `scripts/run_elevated.ps1` — 语法校验 + 提权发起 + 等待日志
- `purple_probe.ps1` (repo `windows-persistence-drill`) — 攻防演练探针：`plant` / `status` / `clean`，自动算检出率与清除率
- `scripts/uninstall_selftest.ps1` — 卸载器自检：基线→跑厂商静默卸载→复查→缺陷分级与悬空引用报告
- `references/integration-points.md` — 驻留点位全表、卸载器自检清单、合规做法与反模式
- `red-team-drill.md` (repo `windows-persistence-drill`) — 演练点位表、不模拟项及原因、蓝队字段级取证要素、评分口径
- `references/powershell-traps.md` — 17 类实测陷阱与正确写法
