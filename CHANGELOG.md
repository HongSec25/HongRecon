# Changelog

## 2.4.1
Fixes found testing real targets (HTB Starting Point and Academy Footprinting): SMB, SNMP, DNS and
NFS all confirmed working end to end, with these bugs fixed along the way.

### Changed
- Findings from port scans now show the port (`tcp_quick_detail@21/tcp` in reports).
- SNMP checks wait longer for replies (`onesixtyone -w 100`); `snmpwalk` replaced with
  `snmpbulkwalk`, which fetches many values per request instead of one.

### Fixed
- A target that only answered the `public` SNMP community string had been missed entirely, and a
  full SNMP walk over a slow link could hit the 15-minute timeout and return nothing.
- `enum4linux-ng`'s domain password policy settings (e.g. `DOMAIN_PASSWORD_COMPLEX: false`) were
  reported as "Credential-like string in output".
- NFS exports restricted to a network range (e.g. `10.0.0.0/8`, as seen in real `showmount` output,
  which on HTB can cover the whole lab network) were not flagged at all. New medium-severity
  "NFS export restricted to a network range".
- An SNMP community string other than `public` / `private` found by `onesixtyone` was not reported.

## 2.4.0

### Added
- Interactive console (`hongrecon` with no arguments, `--console` or `--interactive`), modelled on
  msfconsole: `set` / `show options` / `use <profile>` / `search` / `info` / `run`, result browsers
  `hosts` / `services` / `findings` / `report`, tab completion and history. Scans go through the
  normal argument parser, so nothing is possible that the command line does not allow.
- End-of-scan summary: services, findings ranked high / medium / info, and a "Check these" list of
  commands that failed, timed out, were skipped or returned nothing.
- A hostname (redirect or `--hostname`) starts `dns-zone-transfer`, `dnsrecon` and `vhost-enum` for
  its domain. Subdomains they find get the web checks (at most 6 virtual hosts). Connections go only
  to the target address; `--no-vhost-discovery` turns this off.
- `searchsploit` commands suggested in `manual_commands.md`. They are never run.
- `--deep` for the thorough directory scan.
- New config keys: `severity` and `once` (patterns), `fallback` and `finds_names` (plugins), `auto`
  (plugin options). New patterns for exposed files, private keys, credentials, phpinfo and login panels.
- MIT license and an educational-use notice.

### Changed
- New startup banner, live status line and colours readable on light and dark terminals.
- Faster default directory scan: small word list, `php,html,txt`, depth 1.
- `feroxbuster` falls back to `gobuster`, `ffuf` or `dirsearch`; missing tools are listed with one
  install command.
- Service plugins no longer repeat nmap version detection (HTTP, LDAP and mail keep `-sV`);
  `nmap-postgres` only suggests commands.
- No directory brute force on Windows system listeners (WinRM ports and 47001).
- HTML report: summary cards, navigation, severity and partial-result states.
- The base config may be owner-writable for non-root users; extra configs stay strict.

### Fixed
- A port missed by the quick scan was never checked again.
- Silent UDP ports were listed as open services and probed with TCP tools.
- False or repeated findings: SMB "null session" headings, any Windows HTTP server as WinRM, any
  MongoDB reply as open access, "NOT VULNERABLE", and one problem counted several times.
- Zone transfers were never flagged; exposed files found by `feroxbuster` were not reported.
- Interrupted commands vanished from reports, and unidentified ports showed as "no open ports".
- HTTPS virtual hosts: the `curl` checks now send the name in the TLS handshake (SNI).
- Colour codes from tools appeared in output as `[94m`.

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
