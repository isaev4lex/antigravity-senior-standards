# Security Policy & Threat Model

## Security Guarantees

**Senior Standards** runs 100% locally inside your user profile (`~/.gemini/config/plugins/senior-standards` on macOS/Linux; `%USERPROFILE%\.gemini\config\plugins\senior-standards` on Windows) using only the Python 3.10+ standard library:

- **Zero Telemetry & Zero Network Calls:** No hook, script, rule, or skill ever opens a network socket or transmits prompts, file paths, or code externally.
- **Zero Third-Party Dependencies:** `0` PyPI packages and `0` npm packages - eliminating supply-chain attack surface.
- **Fail-Safe Non-Destructive Execution:** Pre-tool and stop hooks inspect JSON metadata on `stdin` and local source ASTs read-only (`lstat` symlink rejection + owner UID verification on POSIX). Hooks never delete user files, never mutate git history, and never execute privileged system commands.
- **Host & Infrastructure Protection (`InfraSecurityPolicy` & `ShellCommandPolicy`):**
  - Blocks `NOPASSWD` sudoers edits, password piping (`sudo -S`, `sshpass`), world-writable/SUID `chmod 777`/`666`/`+s`, `PermitRootLogin yes`, firewall/TLS disabling, and unauthenticated `0.0.0.0` DB/Docker binds across both shell executions and chat reply snippets.
  - Blocks silent killing/restarting of desktop apps/browsers, unauthorized OS autostart (`LaunchAgents`, `systemd/user`, `schtasks`, Windows `Run` registry keys), and detached local zombie background processes (`nohup`, `disown`, `setsid`).
- **Continuous OWASP Top 10 Static Scanning (`AstAndVulnerabilityScanner`):**
  - Audits modified files before turn completion for SQL injection, command injection (`shell=True`), unsafe deserialization (`pickle`, `yaml.load`), `eval`/`exec`, DOM XSS (`innerHTML`), hardcoded client secrets, and disabled TLS certificate verification.

## Supported Versions

| Version | Supported | Platforms |
| :--- | :--- | :--- |
| `6.8.x` | Yes | macOS, Linux, Windows (Python 3.10+) |

## Reporting a Vulnerability

Please report security issues privately via [GitHub Security Advisories](https://github.com/isaev4lex/antigravity-senior-standards/security/advisories/new) rather than opening a public issue. Include reproduction steps, OS/Python version, and impact assessment.
