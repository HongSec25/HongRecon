# Changelog

## Unreleased

- No more directory brute force on Windows system listeners (WinRM ports and 47001).

- Silent UDP ports now get only UDP checks (SNMP, TFTP), not SMB and other TCP tools.

- Fixed: a port missed by the quick scan was never checked again; the full scan now covers all ports.
- Fixed: the `enum4linux-ng` section heading "(null session)" was reported as a HIGH finding.
- Fixed: colour codes from tools showed up as `[94m` in output and findings.

- Fixed: silent UDP ports (`open|filtered`) were listed as open services. They are still probed, but
  shown separately as "no reply".

- Fixed: a hostname never started `vhost-enum` or the DNS plugins on a real run (empty command line
  defaults were treated as user settings).

- Fixed: one problem could appear as several findings (an open MongoDB showed as 4 HIGH). Patterns
  with the new `once` key are reported once per port.

- The summary and reports now have a "Check these" list: commands that failed, timed out, were
  skipped or returned nothing, including nmap script checks with no script results.

- Subdomains found by a zone transfer or `vhost-enum` now get the web checks automatically (at most
  6 virtual hosts; wildcard answers are ignored). New plugin key `finds_names`.
- Fixed: the curl checks on HTTPS virtual hosts did not send the name in the TLS handshake (SNI).
  Other tools still send it only as the `Host` header, and the scan says so.

- New terminal colours that stay readable on light, dark and transparent backgrounds: green
  banner, orange instead of yellow, grey instead of faint text. `NO_COLOR=1` turns colour off.

- A discovered hostname (redirect or `--hostname`) now starts `dns-zone-transfer`, `dnsrecon` and
  `vhost-enum` for its domain, still only against the target address. New option key `auto`.
  `--no-vhost-discovery` turns this off.
- A `searchsploit` command is suggested in `manual_commands.md` for each product and version.
- Fixed: ports found before an interrupted service scan were reported as "no open ports found".
- Fixed: the zone transfer pattern could never match `dig` output.
- Fewer false findings: WinRM needs a 401/405 from `/wsman`, MongoDB needs a returned database
  list, and "NOT VULNERABLE" no longer counts.

- Console: plugin options can be set (`set dns-zone-transfer.domain box.htb`), are listed by
  `show options` and tab-completed.
- Missing tools: preflight prints one `sudo apt install` line; `feroxbuster` falls back to
  `gobuster`, `ffuf` or `dirsearch` (new plugin key `fallback`). The fallbacks use the quick settings.
- Service plugins no longer repeat nmap version detection (scripts are forced with `+`); the HTTP,
  LDAP and mail plugins keep `-sV` for TLS ports. `nmap-postgres` is now manual commands only.
- Added the MIT LICENSE and an educational-use notice.

- Faster default directory scan: `feroxbuster` now uses the small `common.txt` list (new wordlist
  key `dirs_small`), extensions `php,html,txt` and depth 1. The previous thorough settings are in
  `feroxbuster-deep` (off by default; `--deep`, or `set deep true` in the console).
- Fixed: feroxbuster output was never matched against finding patterns, so exposed files such as
  `.env` were not reported as findings.

- Interactive console (`hongrecon` with no arguments, or `--console`), modelled on msfconsole:
  `hong >` prompt, `set` / `show options` / `use <profile>` / `search` / `info` / `run`, result
  browsers `hosts` / `services` / `findings` / `report`, tab completion and history. Scans are
  started through the normal argument parser, so nothing is possible that the CLI does not allow.
- CLI redesign: one shared startup banner (full panel with block logo and a VERSION / MODE /
  PLATFORM / PRIVILEGES / PLUGINS table in interactive mode, compact panel in CLI mode),
  `--interactive` as an alias of `--console`, `[*] [+] [!] [-]` markers in the feed, a pinned live status line with spinner / elapsed time / running tools, commands hidden
  unless `-v`, `NO_COLOR` honoured, classic one-line format when piped.
- End-of-scan summary: services table plus a SENSITIVE FINDINGS table ranked high / medium / info.
- Patterns take an optional `severity` (high, medium, info); every shipped pattern has one. New
  patterns: sensitive files (.git, .env, backups), private keys, credential-like strings,
  phpinfo, admin/login panels. Reports rank and label findings by severity.
- Interrupted commands (Ctrl+C, target timeout) are now recorded as `interrupted` instead of
  vanishing from the report; reports show a "partial results" banner.
- HTML report: stat cards, section navigation, status badges, per-target complete/partial state.
- The base config may be owner-writable for non-root users (CI runners); extra configs stay strict.

## 2.3.0
Performance
- Detail scans start from nmap's "Discovered open port" lines during `-p-`, so late ports are
  enumerated while the full scan is still running.
- The quick scan uses an explicit top-N port list and the full scan excludes exactly that list.
- `--max-per-target` caps concurrent commands against one host (protects fragile boxes).
- `--timing` sets the nmap `-T` template.
- Profiles (`--profile gentle|ctf|thorough`), defined in the config; explicit flags still win.

Security
- whatweb no longer follows redirects (it could leave the target and scan other sites).
- Disk-space guard (`--min-free-mb`) and a size limit for files tools write themselves
  (`--max-file-mb`, via `prlimit`).
- Commands run as root are refused if the binary is not root-owned or is world-writable.
- Passwords are also masked inside tool output files, including when split across read chunks.
- Evidence manifest (`report/manifest.sha256`) and `--verify <target dir>`.
- `--exam` mode: refuses banned tools/tags and shell plugins, and requires `--scope`.

## 2.2.0
- Finding-triggered plugins (`triggered_by`): wpscan and joomscan start only after the CMS is detected.
- Virtual hosts: `--hostname`, automatic redirect probing, web plugins re-run per hostname through the
  Host header. No DNS lookups and no `/etc/hosts` changes.
- HTML report per target (`report/index.html`) and a top-level `results/index.html` + `summary.json`.
- Diff against the previous run (`summary.prev.json`, "Changes since previous run" section).
- Status table on demand: Ctrl+\ or `kill -USR1 <pid>`.
- Credentials for authenticated plugins: `--username`, `--password-file`, `--domain`; the password is
  masked in every log, report and console line.
- `--proxychains` (every tool through proxychains4, TCP connect scans only).
- `--cherrytree` export (`report/cherrytree.ctd`).

## 2.1.0
- Custom ports (`-p`), `--force-services`, `--target-timeout`, `--global-timeout`.
- Separate port-scan pool (`-mp`) and priority scheduling.
- Plugin options (`--<plugin>.<option>`), `requires`, `negative_services`, `require_ssl`,
  per-plugin instance limits, `root` flag, tag groups (`web+safe,smb`).
- Config layering (`user.json`, `--add-plugins-dir`), `--wordlist` override.
- About 15 new plugins; alternative dir busters (gobuster, ffuf, dirsearch) and wpscan, off by default.
- Project restructured: packaged config, `scripts/`, `docs/`, `tests/`, CI.

## 2.0.0
- Package rewrite: strict config validation, scope guards, privilege dropping,
  sanitised output, bounded process execution, `--resume`, `--check`.

## 1.0.0
- Initial single-file version.
