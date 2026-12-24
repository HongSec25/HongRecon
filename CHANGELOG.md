# Changelog

## 2.5.0
Windows development support, structured and correlated findings, cross-tool hostname discovery, 12 new
plugins, a service inventory, tool/version checks and CLI polish. New plugins change what a real scan
runs: see the notes at the end for what has and has not been verified.

### Added
- Banner-guided notes: `version_notes` in the config map the product and version nmap reports to advice
  (8 shipped: ProFTPD, vsftpd, Samba 3, old OpenSSH, Apache 2.4.49/50, Exim, Tomcat, IIS 6). Shown in the
  summary, `manual_commands.md`, the HTML report and `summary.json`. Advisory only; nothing is run.
- The summary suggests `--profile vpn` when common services (ssh, smb, http...) come back with no version
  or an open port goes silent in the detail scan, at the default -T4.
- `--profile vpn`: for VPN labs that drop probes under load (-T3, 2 port scans, 4 commands, 3 per target, UDP
  kept). A full scan at -T4 against an HTB lab lost versions and script output; -T3 did not.
- `smbmap-recursive` (depth-3 share listing) starts after a null/guest-session finding, the first SMB
  follow-up driven by another tool's result.
- **Runs on Windows for development.** The package could not even be imported there (`pwd`,
  `os.geteuid`, `os.killpg`, POSIX-only signals). All platform differences now live in
  `hongrecon/compat.py`. Unit tests, `--check`, `--list-plugins`, `--dry-run`, `--verify` and report
  generation work on Windows; the "Linux only" start-up refusal is now a warning for real scans.
- **Structured findings.** Each finding carries `severity`, `confidence` (`confirmed` / `likely` /
  `possible`, a new optional pattern key), the evidence file and the port. `summary.json` has
  `schema_version: 2` with these fields (old keys are unchanged); the Markdown and HTML reports
  show confidence and link the evidence file. Findings are ranked by severity, then confidence.
- **Hostname leads from any tool.** TLS certificate names, `FQDN` / `DNS_Computer_Name` /
  `dnsHostName` / smb-os-discovery domain lines and nmap's "did not follow redirect" notice now
  start the same virtual-host and DNS follow-ups as a redirect or `--hostname`. Each name is acted on
  once, filtered to clean DNS names, and listed in the reports (`hostnames` in `summary.json`).
- CI also runs the unit tests on Windows. New tests drive real subprocesses (timeout, whole-tree
  kill, cancellation, per-target limit, output cap) with the Python interpreter as the tool.

- **12 new plugins and 3 finding patterns** (65 plugins in all): `nmap-smb-ms17-010` (the read-only
  check only; no crash-prone SMB scripts), `ftp-anon-list` (lists files, only after an anonymous-login
  finding), `nmap-kerberos` (manual hints), UDP `nmap-ntp`, `nmap-ipmi`, `nmap-ike`, `nmap-netbios-ns`,
  `elasticsearch-info` / `elasticsearch-root`, `docker-api`, `nmap-oracle`, `nmap-rmi`; `nmap-http` also
  runs `http-git` and `http-webdav-scan`. New aliases and port hints for Kerberos, IKE, Oracle, RMI,
  LDAP global catalog and the UDP services. New patterns: exposed `.git`, Elasticsearch and the Docker
  API answering without authentication.
- **Plugin metadata.** Every plugin now has a `description`; `docs/plugin-catalog.md` is generated from
  the config (`python -m hongrecon.plugindocs --write`) and a test fails if it goes stale.
- **Cross-tool correlation.** A second independent tool reporting an already-recorded finding is kept as
  `also_seen_in` and raises confidence one step; one tool repeating itself does not.
- **Next steps.** Patterns carry optional `advice`; the reports and the end-of-scan summary list what to
  do by hand per finding kind.
- **Service inventory.** `report/inventory.csv` per target and `results/inventory.csv` for all hosts
  (formula-like banner text is neutralised); the index page has an all-host service table and
  high/medium/info counts per host.
- **Tool checks.** `--check` lists every tool the selected plugins use with path, version and users, and
  the plugins that need root. `--list-plugins` shows each plugin's description and tool availability.
- **CLI.** The CLI banner shows platform, privileges and plugin counts; the status line counts finished
  commands; the end summary shows confidence, hostnames and next steps; the console's `findings` has a
  confidence column. Windows consoles get escape-sequence support enabled (or plain output if refused).
- **Duplicate prevention.** The scanner refuses to start a plugin run name twice, at the single point
  every discovery path goes through.

### Fixed
- The report no longer calls a name given with `--hostname` a "virtual host" when the target has no web service:
  it lists hostnames with their source and says whether any was tested as a virtual host.
- Severity: "NFS export restricted to a network range" is `info` (a lead, not a weakness) and "SMB null/guest
  session" is `medium`. Reports now say severity ranks what to look at first and is not a risk score.
- Suggested manual commands carry a note: hydra and similar are optional password guessing that needs written
  authorization; crackmapexec/ipmitool entries only try an empty login. They are still never run.
- The console summary no longer leaves commands on silent UDP ports out of its "ok" count (it showed 28 while
  the report showed 30).
- A service nmap cannot identify (custom FTP banner) shows its banner in the services table and is no longer
  re-probed by the version retry, which cannot help.
- An open port that answers without a product or version is probed once more with `--version-intensity 9`
  (`<scan>_versions`); a slow banner no longer leaves it blank.
- Findings from nmap host-level scripts name the script (`host smb2-security-mode`) instead of the scan.
- The summary explains that silent UDP ports are usually filtered, and suggests a manual `snmpwalk` for 161/udp.
- Finding text no longer starts with nmap's `|` / `|_` script decoration (e.g. the SMB signing finding).
- A TCP port found open in discovery but silent in the detail scan (host dropped off or rate-limiting) is now
  warned about in the summary and still gets its port-based checks, instead of silently losing its version.
- An nmap `State: VULNERABLE` finding now carries the vulnerability title from the line above it, so two
  vulnerabilities on one port stay separate and readable.
- Failed commands on UDP ports that never answered (e.g. `snmpwalk` on a silent 161) no longer count as
  "not completed" in the summary.
- `smbmap-recursive` failed on Kali (smbmap 1.10.7 has no `-R`); it now uses `-r --depth 3`. One nmap
  vulnerability block (IPMI cipher zero) was reported twice because the `VULNERABLE:` header matched too.
- UDP discovery missed services that are not in nmap's top-20 UDP ports (IPMI on 623 never appeared).
  A second UDP scan now always covers 53, 69, 123, 137, 161, 500, 623 and 1434 with `--max-retries 3`
  (UDP replies are easily lost on a VPN); it is skipped with `--no-udp`.
- SNMP hosts with a non-default community string produced an empty walk: `snmpwalk` only tried `public`.
  Community strings found by `onesixtyone` now get their own walk (each once, at most 3 per target,
  only clean values).
- SNMP checks ignored the discovered port: `onesixtyone` now gets `-p {port}` and `snmpwalk` uses
  `host:port`, so SNMP on a non-standard port is no longer probed on 161.
- `--verify` crashed on a manifest that was not valid UTF-8. The scan summary now prints the manifest's
  own SHA-256 and `--verify --manifest-hash` checks it, since a manifest cannot vouch for itself.
- A missing `nmap` now stops the scan with one clear message instead of 60 "missing" commands. "No
  targets" and `--help` now show examples. README and `install_kali.sh` explain the venv Kali requires.
- Found on the first real Kali run (HTB): commands that do not use the port (`enum4linux-ng`, `smbmap`,
  `smbclient-list`, `showmount`, `rpcinfo`, `rpcclient-null`, ...) ran once per port, so `enum4linux-ng`
  ran twice for about five minutes. They now run once per host (`per_port` overrides). New plugin keys
  `quiet_ok` and `per_port`.
- `nmap-smb-ms17-010` was listed under "check these" because it prints nothing on a host that is not
  vulnerable (`quiet_ok`).
- Host-level nmap script findings (e.g. SMB signing) now say `host` instead of the scan's name; the
  confidence column shows the full word instead of `conf`.
- `--check` showed colour codes (enum4linux-ng, sslscan, joomscan) and a log timestamp (dnsrecon) in
  version strings.
- The install hint listed `snmpbulkwalk`, which is not a package; it is in `snmp` (missed when 2.4.1
  switched from `snmpwalk`).
- On Windows a "graceful" stop could never work for console tools; the process tree is now ended
  immediately instead of after a 3 second grace period.

### Notes
- Verified by automated tests on Windows (unit tests, real subprocesses with Python as the tool, mocked
  tools, dry-run end to end through the CLI): config validation, plugin matching and command
  construction, process timeout/cancel/tree kill, findings, correlation, leads, reports, evidence
  manifest.
- NOT verified (needs a Kali run): the new plugins' real command lines and output against live
  services, whether the new patterns match real tool output, real nmap TCP/UDP scans, root privilege
  dropping, `prlimit`, `--check` version strings of the installed tools, the live status line and
  Ctrl+C on a real terminal.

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
