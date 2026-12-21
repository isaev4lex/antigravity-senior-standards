id: target-runtime-resilience
when: Writing OS/shell/batch/PowerShell/container/cron/recovery scripts, reboot/safe-mode/offline/firewall cutovers, or runnable tools and step-by-step instructions for end users
concepts: runtime_cutover_ergonomics
tools: [write_file, edit_file, run_command]
paths: [.bat, .cmd, .ps1, .vbs, .reg, .service, entrypoint.sh]
code: [.bat, .cmd, .ps1, bcdedit, safeboot, RunOnce, iptables, nftables, ufw, initramfs]
pinned: false
checked_by: file_policy, shell_policy
---
TARGET-RUNTIME SIMULATION, POINT-OF-NO-RETURN & HUMAN ERGONOMICS PROTOCOL:
1. STATE-BY-STATE RUNTIME MATRIX: Trace every state where each file or step executes (normal OS vs Safe Mode/recovery/early-boot, dev host vs stripped container/cron without `$PATH`/TTY, online vs offline/air-gapped, target OS encoding/codepage/CRLF). Verify every called binary, daemon/service, and privilege check actually works in THAT state.
2. DIRECT CAPABILITY PROBE (ZERO PROXY PRE-CHECKS): Never test privileges, health, or readiness via an unrelated proxy service (`net session` fails in Windows Safe Mode and CIS-hardened hosts because `LanmanServer` is stopped; ICMP `ping` fails when firewalled; `$USER == root` fails under capabilities). Probe the exact target subsystem directly (e.g. `fltmc` or `bcdedit /enum {current}`, target TCP/HTTP endpoint, real writable path) or run the idempotent target command and inspect its real exit status.
3. POINT-OF-NO-RETURN & UNBLOCKABLE ROLLBACK: Treat any offline step, reboot, or SSH/firewall/auth cutover as a Point of No Return (zero ability to re-send a hotfix file mid-flight). Rollback/cancel/unlock scripts MUST NEVER hard-abort on a pre-check before attempting the actual cleanup action, and redundant manual steps that conflict with automated cleanup (`RunOnce`/timers) must be omitted.
4. RECIPIENT ERGONOMICS (ZERO RAW CLI FOR NON-DEVELOPERS): Calibrate artifacts and recovery steps to who is at the keyboard - auto-elevate double-clicked desktop tools (1-click UAC/GUI) and lead with built-in GUI recovery before punctuation-heavy CLI syntax.
