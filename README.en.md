# windows-app-footprint · Windows leftover & persistence cleaner

**Windows only · PowerShell 5.1 / 7 · no dependencies · MIT**

Read-only audit and destructive cleanup are strictly separated: the auditor never
writes, and the remover only touches what you explicitly pass to it.

🇨🇳 中文说明见 [README.md](README.md)

---

**Download (no clone needed)**: [Releases v1.1](https://github.com/benben858588/windows-app-footprint/releases/tag/v1.1)

- `windows-app-footprint_user_v1.1.zip` (11 files) — you just want one piece of software gone from your own PC.
- `windows-app-footprint_v1.1.zip` (13 files) — you build software that persists and want the uninstaller self-test. The drill probe lives in its own repo: [windows-persistence-drill](https://github.com/benben858588/windows-persistence-drill).

## Is this for you?

**Yes, if you:**

- Uninstalled an app that still starts at boot, still shows pop-ups, or still owns folders and registry keys → find it with `audit_software.ps1`, remove it with `remove_software_elevated.ps1`.
- Have a stubborn pop-up window and no idea which program owns it → `find_window_owner.ps1` maps a live window title to its process, exe path and code-signing subject.
- Ship your own Windows client (especially one with a service, autostart or auto-update) and want to know whether your uninstaller would be flagged as PUA → `uninstall_selftest.ps1` returns `PASS / PASS-with-defects / FAIL` plus a defect table.
- Work in IT and need to answer "how much did this machine actually get written to", or verify that a silent push-uninstall was clean.
- Are blue team / security R&D and need to prove your EDR or cleaner actually detects real persistence points → use the separate repo [windows-persistence-drill](https://github.com/benben858588/windows-persistence-drill) (advanced, requires admin).

**No, if you:**

- Are on macOS or Linux. This targets Windows persistence mechanisms only.
- Want a GUI "force uninstall anything" button. These are scripts; you read the `-DryRun` output before deleting.
- Expect the tool to decide what is safe to delete. Same-named neighbours, shared runtimes and user documents can all match a keyword — **ownership must be confirmed by a human**; the scripts only provide evidence.
- Need to remove a kernel driver. Detection is reported; removal belongs to the vendor's own uninstaller.

---

## Layout

```
windows-app-footprint/
├── SKILL.md                     the workflow, written for an AI agent, readable by a human
├── README.md / README.en.md     Chinese / English entry point
├── LICENSE                      MIT
├── agents/doubao.yaml           skill metadata (display name, trigger description)
├── scripts/
│   ├── find_window_owner.ps1        window title -> owning process (read-only)
│   ├── audit_software.ps1           full footprint audit, 9 sections (read-only)
│   ├── remove_software_elevated.ps1 ordered removal, supports -DryRun
│   ├── run_elevated.ps1             syntax-check first, then UAC launch + log wait
│   └── uninstall_selftest.ps1       baseline -> vendor uninstaller -> re-audit -> verdict
└── references/
    ├── integration-points.md    persistence point map + 13-item uninstaller checklist + anti-patterns
    └── powershell-traps.md      17 PowerShell traps actually hit while building this
```

## Quick start

```powershell
# read-only audit, ~2-5 min, no admin needed (but see the limits below)
.\scripts\audit_software.ps1 -Keyword 'notepad++' -Deep

# who owns this window? most accurate while the popup is still on screen
.\scripts\find_window_owner.ps1 -Title 'part of the title'

# preview, then remove
.\scripts\remove_software_elevated.ps1 -DryRun -ProcessName 'foo' -Service 'FooSvc' `
    -RegKey 'HKCU\SOFTWARE\Foo' -Dir 'C:\Program Files (x86)\Foo'

# test your own uninstaller (the script deletes nothing itself)
.\scripts\uninstall_selftest.ps1 -Keyword 'MyApp' -SilentArgs '/VERYSILENT','/NORESTART'
```

Anything touching `HKLM`, services or scheduled tasks must run elevated — start it
through `run_elevated.ps1`, which parses the script first so you never end up in the
"clicked UAC, script never ran, log empty" trap.

## What an "uninstalled" app can still own

The audit covers nine categories:

| Point | Notes |
|---|---|
| Autostart | `Run`, `RunOnce`, **the Run sub-key form** (most tools skip it), Startup folder shortcuts |
| Services & sentinels | `Auto` services, `sc failure` auto-restart, two processes that respawn each other |
| Scheduled tasks | UI-visible ones **and entries that exist only under `TaskCache`** |
| Shell extensions | registered COM extensions and Win11 MSIX-packaged ones (`-AllUsers` + admin) |
| File associations | own ProgIDs, hijacked fallback default values on `.html`/`.svg`, URL protocol handlers |
| Registry integration | `App Paths`, `RegisteredApplications`, `Clients\StartMenuInternet`, uninstall entries |
| Data folders | `%APPDATA%`, `%LOCALAPPDATA%`, `%ProgramData%`, **custom roots like `C:\FooApp`** |
| Caches | icon cache, `Microsoft\Tracing` keys, `CloudStore` app metadata |
| Drivers | `pnputil` driver store (reported, never auto-deleted) |

The uninstaller self-test grades leftovers into CRITICAL / HIGH / MEDIUM / LOW, lists
**dangling references** (entry still registered, target file gone — one failed logon
event per boot, and the classic EDR PUA signal), and flags anything **created during
the uninstall** itself.

## Measured results

- Three consumer suites (browser + screensaver + phone assistant) fully removed: service, sentinel, `TaskCache`-only task, MSIX drag-drop extension and a hijacked `.htm` fallback all went to zero; ~1.5 GB reclaimed; the vendor's other product and the user's 14 pre-existing autostart entries untouched.
- A mind-mapping tool's "file received, open now" nudge popup never returned after its cloud-sync residue was cleared.
- An in-house watchdog-style tool judged `FAIL` by the self-test (uninstaller exited 0 but left the service binary on disk and never registered an uninstall entry). After fixing it, the same command returned `PASS`: `baseline 19 -> 6 groups, defects 0`.
- The drill (separate repo `windows-persistence-drill`) ran the full loop on 14 points: detection 14/14, removal 14/14, zero markers left anywhere, no side effects.

## Limits

- Elevation is required to see `TaskCache` tasks, services, `HKLM` writes, ACL-locked `%ProgramData%` sub-folders and packaged shell extensions. A non-elevated residual count is always a **lower bound** — "not visible" is not "not present".
- Baseline and re-audit must run at the **same privilege level**, otherwise protected entries vanish from the diff and you get a false PASS.
- Keyword matching produces false positives (GUID/version substrings, colliding folder names). Re-read `Published Name` / `Provider Name` and inspect directory structure before deleting.
- No kernel-driver removal, no per-profile sweep of other users, no guarantee against cloud-pushed re-installation (disconnect network first for self-healing products).

## Safety and compliance

1. Every destructive action needs explicit parameters; there is no "delete by keyword" shortcut, and `-DryRun` is the documented default path. Back up or create a restore point first.
2. The drill probe `purple_probe.ps1` (separate repo [windows-persistence-drill](https://github.com/benben858588/windows-persistence-drill)) writes markers into the registry and file system (including `HKLM` services and scheduled tasks, admin required). Hard design constraints: payload is always `cmd.exe /c exit 0` (no network, no side effects), every object carries the `PTProbe-` prefix, `-DryRun` preview, `clean` + `status` double verification. **Run it only on your own device or an isolated VM.**
3. This package ships detection, verification and removal capability only. It does not provide recipes for hostile persistence: no hidden-task recipe, no mutual-respawn pair, no anti-uninstall trick, no generic file-association hijack. Those appear only as anti-patterns explaining why an app gets flagged as PUA.

## Using it as an agent skill

The folder is already a skill package. Drop it into an agent workspace skill directory
(for example `.user_skills\`): `SKILL.md` frontmatter defines the triggers and
`agents/doubao.yaml` supplies the display name. Then asking "fully uninstall this app /
check for leftovers / test my uninstaller" will match it.

## License

MIT. Replace the copyright line in `LICENSE` with your own name if you fork or re-release.

