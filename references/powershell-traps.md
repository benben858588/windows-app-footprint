# PowerShell 清理脚本的实测陷阱

每一条都是真实踩到并导致返工的，不是通用建议。

## 1. 注册表路径漏冒号 → 静默失效（最严重）

```powershell
Get-ChildItem 'HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall' -EA SilentlyContinue
```

`HKCU\` 少一个冒号，PowerShell 按**文件系统相对路径**解析，配 `-EA SilentlyContinue` 后什么都不报错、什么都不返回。后果：卸载登记项没删掉，多花一轮 UAC 提权才发现。

- 正确写法：`HKCU:\SOFTWARE\...`
- 更稳的做法：**注册表操作统一走 `cmd /c 'reg query|delete "..."'`**，路径用 `HKLM\`、`HKCU\` 原生形式，用 `$LASTEXITCODE` 判断存在性，彻底绕开 provider 语义。

```powershell
cmd /c ('reg query "{0}" >nul 2>&1' -f $k); $exists = ($LASTEXITCODE -eq 0)
```

## 2. 读默认值用 provider 不可靠

`(Get-Item $p).'(default)'` 会返回空字符串，即使 `reg query` 显示有值；`(Get-Item $p).'(default)'.ToString()` 在值为空时直接抛 "You cannot call a method on a null-valued expression"，把整段脚本打断。

- 读默认值：`cmd /c 'reg query "路径" /ve'`
- 写默认值：`cmd /c 'reg add "路径" /ve /d "值" /f'`
- 判断空值前先 `[string]` 转换

## 3. 解析期语法错误让提权脚本一行都没执行

PowerShell 先整体解析再执行。嵌套花括号写错时报错定位在别处（`行12 列207: Missing closing '}'`），而 `Start-Process -Verb RunAs` 早已返回成功，日志文件**根本没生成**——看起来像"用户没点 UAC"，实际是脚本没跑。

发起提权前必须校验：

```powershell
$t=$null;$e=$null
[System.Management.Automation.Language.Parser]::ParseFile($path,[ref]$t,[ref]$e) | Out-Null
if($e.Count){ $e | ForEach-Object { "line $($_.Extent.StartLineNumber): $($_.Message)" }; exit 1 }
```

## 4. 日志只在结尾写 → 崩溃即全丢

第一版脚本用 `$log | Set-Content` 收尾，中途被杀或走完全盘扫描就没有任何记录。

- 改为**增量写**：首行 `Set-Content`，之后每条 `Add-Content`
- 或让主循环里直接 `Write-Host` 到重定向文件
- 排查脚本另存一份到 `$env:TEMP`，别只写自己的私有目录

## 5. 删 Shell 扩展目录：被 explorer.exe 占用

`regsvr32 /u` 注销成功、进程全清、服务已删，安装目录里仍剩一个 `XxxShellExt64.dll` 删不掉——它被映射进 `explorer.exe`。定位方法：

```powershell
Get-Process | Where-Object { try { $_.Modules | Where-Object FileName -like "$dir*" } catch {} }
```

唯一解法是结束 explorer → 删 → explorer 会自动重启（会关掉用户打开的文件夹窗口，**必须提前告知**）。

## 6. 全盘扫描把调用拖死

`Get-ChildItem C:\ -Recurse -Include *.scr` 和遍历 `HKLM\SOFTWARE\Classes\CLSID` 都会超过 2 分钟前台区间，被自动转后台，甚至整段拿不到输出。

- 限定根目录（`$env:APPDATA`、`$env:LOCALAPPDATA`、`C:\ProgramData`、两个 Program Files、各固定盘符根 depth-1），不做 `C:\` 全扫
- 需要找散落文件时单独起一个后台任务，别和主清理耦合
- 注册表用 `reg query HKLM /f "关键字" /s /k` 反而比 provider 遍历快得多

## 7. 关键字搜索的假阳性

`pnputil /enum-drivers` 命中的其实是某音频驱动 `Extension ID: {...3e39040c360c}` 里的数字片段。任何按子串的搜索都要回读上下文字段（`Published Name`、`Provider Name`）再下结论。同理 `reg query /f` 会命中值和键名，注意加 `/k` 限定。

## 8. 提权进程的用户上下文

`Start-Process -Verb RunAs` 起的脚本仍以**当前登录用户**身份运行（带管理员令牌），所以 `HKCU`、`$env:APPDATA` 指向同一个用户，不需要额外处理。但 `Get-AppxPackage -AllUsers` 只有提权才不报"拒绍访问"。

## 9. 顺序问题

正确顺序：**停服务 → 杀进程 → 删计划任务 → 注销扩展 → 删注册表 → 删文件**。
先删文件再停服务，服务会立刻把文件写回来；先杀进程再停服务，服务会把进程拉起来。计划任务放在注册表之前，因为 `PTProbe` 这类任务缓存项在文件已删时仍会残留，删完再补扫一次最稳。

## 10. 原生命令的 stderr 会污染 if 判断

```powershell
if (cmd /c 'reg query "HKCU\...\Run" /v Foo 2>nul') { '存在' } else { '不存在' }
```

键不存在时 `reg.exe` 把错误写进 **stderr**，PowerShell 7 会将原生命令的错误流作为记录并入表达式结果，条件因此为真，报出"已写入"这类假阳性——测试干跑时就这么误判过一次，差点错怪脚本写脏注册表。

判定一律用退出码，重定向写在 `cmd /c` 字符串**内部**：

```powershell
cmd /c ('reg query "{0}" /v "{1}" >nul 2>&1' -f $path, $name)
$exists = ($LASTEXITCODE -eq 0)
```

`audit_software.ps1` 的存在性判断按此实现；演练探针 `purple_probe.ps1`（已拆到独立仓库 windows-persistence-drill）同理 里的存在性判断均按此实现。

## 11. `SilentlyContinue` 会吞掉写失败的真正原因

`$ErrorActionPreference = 'SilentlyContinue'` 下，`Set-Content` 往不存在的父目录写文件**不报错也不写**，脚本却继续往下走，最后报"已创建"。探针 P12 就是这么假成功的。

对策两条，缺一不可：

1. 写之前显式建目录：`New-Item -ItemType Directory -Path (Split-Path $target -Parent) -Force`
2. 写之后**实测复核**，不要相信执行流没断就是成功：`if (-not (Test-Path -LiteralPath $target)) { ... }`

同理，匹配类判断也要防"关键词选错"：只比对注册表**值数据**会漏掉值名才是特征的那种驻留，`-match` 之前先确认比的是哪一侧。

## 12. 读 `(default)` 值：provider 会返回空，PSPath 会报错

```powershell
[string](Get-Item $sub.PSPath).'(default)'      # Run 子键、shell\open\command 上返回空串
cmd /c ('reg query "{0}" /ve' -f $sub.PSPath)   # 路径形如 Microsoft.PowerShell.Core\Registry::HKEY_...，reg.exe 不认
```

实测两者都会静默给出空值，导致排查报告里 `RUN-SUBKEY ... = ` 后面什么都没有——排查的人看不到命令指向哪，等于漏报。正确写法：

```powershell
function Get-DefVal($nativePath) {
  $o = @(cmd /c ('reg query "{0}" /ve 2>nul' -f $nativePath) | Select-String 'REG_SZ') -join ' '
  if ($o -match 'REG_SZ\s+(.*)$') { return $Matches[1].Trim() }
  return ''
}
Get-DefVal $key.Name        # 用 native 路径（HKEY_CURRENT_USER\...），不要用 $key.PSPath
```

`$key.Name` 是 native 形式，`$key.PSPath` 带 provider 前缀——这一字之差就是"读到值"和"读到空"的区别。

## 13. `Start-Process -Wait` 调厂商卸载器会死等

```powershell
Start-Process -FilePath 'C:\Setup\uninstall.cmd' -WindowStyle Hidden -Wait   # 可能永远不返回
```

自研或国产的 `.cmd` 卸载器常有 `set /p` / `pause`。`-WindowStyle Hidden` 只是看不见，控制台照样在等 stdin，于是 `-Wait` 挂死——实测整个自检卡了 9 分钟零输出。正确做法：不带 `-Wait` 启动，自己 `WaitForExit(超时)`，超时用 `taskkill /T /F` 杀进程树，并在结论里明确标注这是**部分卸载**。同理，拼不出静默参数时宁可让用户 `-Interactive` 手点，也不要偷偷等死。

## 14. 对比类判定有两个隐性前提

- **权限级必须一致**：基线非提权、复查提权（或反之），受保护项（`TaskCache` 里的任务、ACL 锁死的 `ProgramData` 目录）会在差异里凭空"消失"，得出"卸载很干净"的假结论。
- **目录根要覆盖自定义安装路径**：只扫 `Program Files` / `AppData` 会漏掉 `C:\FooApp` 这类自研与小厂常用的根目录安装点，而那正是服务 `binPath` 常指的位置。补一轮"所有固定盘符根 depth-1"扫描才闭合。

## 15. 一个点位多个产物：存在性判定要用"任一存在"

```powershell
if (-not (Test-Path $primary)) { continue }   # 跳过整条清理
```

清理逻辑若以"主产物存在"为前提，那么主产物已被上一轮（或厂商卸载器）删掉时，同一点位的其余产物永远清不到。实测就是靠这行漏掉了开始菜单目录。改成产物列表 + 任一存在即存在 + 逐个删逐个复核。


## 16. 访问被拒的文件会读成"0 字节"

```powershell
$len = (Get-Item 'C:\ProgramData\SomeApp\config.json' -ErrorAction SilentlyContinue).Length
if ($len -eq 0) { '配置文件被清空了！' }   # 错：更可能是你根本没权限看它
```

PS 7 里 `$null.Length` 返回 **0**，不是报错。所以对一个 ACL 只给 `SYSTEM`/`Administrators` 的文件（自研管控类软件常这么设），非提权读出来的"长度 0"和真的空文件长得一模一样，据此下"数据被卸载/重装清掉了"的结论是假的。正确做法：判空前先确认对象存在（`if ($i) { ... } else { 'access denied or missing' }`），或者干脆提权复核；报告里要写清这条数据是**在哪个权限级**看到的。实测差点因此误判家长配置被重装抹掉，提权侧同文件仍是原来的 1055 B。

## 17. `.cmd` 里的中文行会让 cmd 读偏，日志缺行、注释被当命令执行

同一条中文 `rem` 注释，两次运行给出两种症状（都实测过）：

- 一次是它下面那行中文 `echo` 整行没进日志，前后同类中文行都正常。把这几行搬到隔离小脚本里又完全正常——**这条没能稳定复现，所以当时不该写"是 65001 代码页跳行"的结论**。
- 一次是控制台直接报错：`'锟斤拷锛涘叏鏂板畨瑁呮椂...' is not recognized as an internal or external command`。那串乱码就是被错误代码页解码的中文，而它原本是 `rem` 注释——说明 **cmd 的行边界从一行中文里读歪了，把注释的后半截当成命令执行**。把那几条中文 `rem` 换成 ASCII 后，同一个脚本连跑两次 `is not recognized` 计数为 0、退出码 0、日志一步不缺。

结论只有一条能落地：**`.cmd` 里凡是参与执行路径的行一律 ASCII**，包括 `rem`（它照样占字节偏移、照样会被读歪），尤其不能挨着 `:` 标签、`goto`、`if (...)` 块。中文只放在给人看的 `echo` 文案里，并且和逻辑块之间留一行纯 ASCII。真要满屏中文，就别用 `chcp 65001` + UTF-8 文件，改成系统 ANSI（简体中文即 GBK/cp936）保存，或者干脆把逻辑挪进 PowerShell 脚本。

配套的日志写法（比追根因更值钱）：

- 写**可验证的事实**，不要乐观断言：`for %%f in (...) do if exist ... set /a NOK+=1` 之后写 `OK copied_files=!NOK! of 4`；注册表写完 `reg.exe query ... && echo OK verified || echo FAIL missing`；计划任务建完 `schtasks /Query /TN "%TASK%"` 回读一次。
- 机器可读的输出（`OK ` / `FAIL ` 前缀）一律 ASCII，方便上层脚本正则捞。