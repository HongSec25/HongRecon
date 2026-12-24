# HongRecon

Multi-threaded service enumeration for CTFs, labs and **authorised** pentests (OSCP-style).
It runs port scans, detects services, then launches enumeration tools for each service in parallel.
No exploitation by default; risky commands are only *suggested* in `manual_commands.md`.

> **Educational project.** Use it for learning: your own machines, labs such as Hack The Box, and systems
> you have written permission to test. Scanning anything else may be illegal. Enumerate manually too: no
> tool guarantees coverage.

## Install (Kali)

```bash
git clone https://github.com/HongSec25/HongRecon.git && cd HongRecon
bash scripts/install_kali.sh          # external tools (nmap, feroxbuster, ...)

# run straight from the clone ...
python3 -m hongrecon --check

# ... or install the `hongrecon` command
pipx install .

# unit tests / development (Kali refuses system-wide pip: use a virtual environment)
python3 -m venv .venv && . .venv/bin/activate
pip install -e ".[dev]" && python -m pytest -q
```

Run scans from a normal user terminal with `sudo` (tools are then dropped to your user; running from a
root shell makes every tool run as root and HongRecon warns about it). Inside a venv, `sudo` does not see
the venv: use `sudo .venv/bin/python -m hongrecon <target>`.

Python 3.9+, standard library only.

**Platforms.** Kali/Linux is the supported platform for real scans: the enumeration tools are Linux
programs and privilege dropping, `prlimit` and the status signals are POSIX features. The package
also imports and runs on Windows for development: the unit tests, `--version`, `--check`,
`--list-plugins`, `--dry-run`, `--verify` and report generation work there. A real scan started on
Windows prints a warning and only works for the tools you have installed; it has not been validated.

### External tools

Only `nmap` is required. Everything else is optional: a plugin whose program is missing is skipped, and
`--check` prints one `sudo apt install ...` line for whatever is missing, then a table of every tool the
selected plugins use: installed or not, its version line, and which plugins use it. It also
lists the plugins that need root. `--list-plugins` shows each plugin's description and whether its tool is
installed.

| Tools | Used for | If missing |
|---|---|---|
| `nmap` | port and service detection, NSE scripts | nothing works |
| `curl`, `whatweb` | web probing, redirect and vhost discovery | those web checks are skipped |
| `feroxbuster` | directory brute force | `gobuster`, `ffuf` or `dirsearch` is used instead (not with `--only`) |
| `smbclient`, `smbmap`, `enum4linux-ng` | SMB and RPC | skipped |
| `dnsutils`, `dnsrecon`, `snmp`, `onesixtyone`, `ldap-utils`, `nfs-common`, `redis-tools`, `rsync`, `sslscan` | per-service checks | skipped |
| `seclists` | wordlists | plugins needing a missing list are skipped |

## Quick start

```bash
sudo python3 -m hongrecon 10.10.10.5                       # sudo = SYN + UDP scans, tools drop to your user
python3 -m hongrecon 10.10.10.5 --no-udp --no-full         # no root needed
sudo python3 -m hongrecon 10.10.10.5 -p 'T:80,443,U:161'   # custom ports
python3 -m hongrecon 10.10.10.5 --force-services tcp/80/http   # skip port scanning
python3 -m hongrecon 10.10.10.5 --dry-run                  # print commands only
python3 -m hongrecon --list-plugins
python3 -m hongrecon --help                                # all options incl. --<plugin>.<option>

# web apps that need a hostname (sent as Host header; no DNS or /etc/hosts changes)
python3 -m hongrecon 10.10.10.5 --hostname box.htb
# a hostname (given, or found in a redirect) also starts the DNS and vhost-enum plugins for its domain;
# skip the slow vhost brute force with --exclude-tags vhost

# authenticated checks once you have credentials (password from a file, masked in all output)
python3 -m hongrecon 10.10.10.5 --username bob --password-file ~/.pw --domain CORP

# the default directory scan is quick; --deep uses the big wordlist, more extensions and recursion
sudo python3 -m hongrecon 10.10.10.5 --deep

# through a pivot, and extra exports
python3 -m hongrecon 10.10.20.5 --proxychains --cherrytree

# fragile target? slower, fewer parallel tools, no heavy brute forcing
sudo python3 -m hongrecon 10.10.10.5 --profile gentle

# VPN lab (HTB) that drops probes under load: -T3, 2 port scans, 4 commands, UDP kept
sudo python3 -m hongrecon 10.10.10.5 --profile vpn

# exam: refuses banned tools, requires a scope, then check later that nothing was altered
sudo python3 -m hongrecon 10.10.10.0/24 --exam --scope 10.10.10.0/24
python3 -m hongrecon --verify results/10.10.10.5 --manifest-hash <sha256 printed at the end of the scan>

# test one plugin without scanning
python3 -m hongrecon 127.0.0.1 --force-services tcp/80/http --only whatweb --dry-run
```

While a scan runs, a status line at the bottom shows a spinner, elapsed time, the tools still running and
the live service/finding counts. **Ctrl+\\** (or `kill -USR1 <pid>`) prints a status table, **Ctrl+C**
stops cleanly and still writes the reports. Commands stay out of the feed unless you pass `-v`
(they are always in `commands.log` and the report). When stdout is a pipe the classic one-line-per-event
format is used. `NO_COLOR=1` disables colour.

When the scan ends, the summary lists the open services and a **sensitive findings** table ranked
`HIGH` / `MED` / `INFO`. Severity is set per pattern (`"severity": "high|medium|info"`) in the config, so you
can rank your own patterns too. Each pattern also has a `"confidence"` (`confirmed` = the tool's output
proves it, `likely`, `possible` = look at it by hand), shown next to the finding in the reports.

Hostnames that tools reveal along the way (TLS certificate names, SMB/NTLM/LDAP domain info, nmap's
"did not follow redirect" notice, redirects) are tracked once each and start the same virtual-host and
DNS follow-ups as a `--hostname` would. They are listed in the reports.

When a second, independent tool reports the same state (say `smbmap` and `enum4linux-ng` both show a
null session), it is added to the finding as corroboration (`also_seen_in`) and the confidence rises one
step. One tool repeating itself never raises it. The reports end each finding kind with a **next step**
to do by hand (patterns carry an optional `"advice"`); nothing in them is run.

### A host with many services (HTB Academy "Footprinting"-style labs)

```bash
sudo .venv/bin/python -m hongrecon 10.129.x.x --hostname inlanefreight.htb -o results
```

- Services with a plugin: FTP, SMB, NFS, DNS, SMTP, IMAP/POP3, SNMP, MySQL, MSSQL, Oracle TNS, IPMI,
  SSH, rsync, RDP, WinRM. Run as root (`sudo`) for UDP: SNMP, IPMI, NTP, IKE, TFTP and NetBIOS are UDP.
- **DNS** needs a domain: give it with `--hostname` (a zone transfer and `dnsrecon` start for it). Hostnames
  in certificates, SMB/LDAP info and redirects are picked up automatically.
- **SNMP** with a custom community string: UDP gives no reply to a wrong string, so the port is listed as
  "open or filtered"; `onesixtyone` finds the string and `snmpbulkwalk` then walks with it.
- Checks that need credentials (mail login, MySQL/MSSQL/Oracle logins, authenticated SMB) are not
  automated: HongRecon enumerates, it does not guess passwords. Once you have credentials,
  `--username` / `--password-file` enable the SMB/RPC checks; the others are in `manual_commands.md`.
- A UDP port missing from the results is often a lost reply: check `scans/udp_key.txt` and
  `scans/udp_top.txt`, and rerun with `--udp-ports 100` or `-p U:161`.

## Console

Run `hongrecon` with no arguments on a terminal (or `hongrecon --interactive`, same as `--console`) for an
msfconsole-style shell with a prompt, tab completion and history. `hongrecon 10.10.10.5` stays the classic
one-shot CLI; both share the same engine and the same startup banner:

```
hong > set targets 10.10.10.5
targets => 10.10.10.5
hong (10.10.10.5) > search smb
hong (10.10.10.5) > use gentle
hong (10.10.10.5 | gentle) > run
hong (10.10.10.5 | gentle) > findings high
```

| Command | What it does |
|---|---|
| `show options` / `set` / `unset` | every option with its current value; `set targets ...`, `set tags web+safe`, `set no_udp true`, and plugin options such as `set dns-zone-transfer.domain box.htb` |
| `use <profile>` / `back` | load or unload a profile from the config |
| `search <term>` / `info <plugin>` | find plugins by name, tag, service; show a plugin's command, options, requirements |
| `check` / `dryrun` / `run` | validate the setup, show the commands only, or scan |
| `hosts` / `services` / `findings [high\|medium\|info]` / `report <host>` | browse the results already in the workspace (also after a restart) |
| `workspace [dir]` / `verify <host>` | change the results directory; check the evidence manifest |

The console adds no capabilities. A scan is started through the normal command line parser: every
value is validated by the same code, passed as `--flag=value` (targets after `--`) and never through a
shell, so a value cannot turn into another flag. Ctrl+C stops a running scan and returns to the prompt.
History is kept in `~/.config/hongrecon/history` (not when running as root).

## Output

```
results/index.html  summary.json  inventory.csv   overview of all targets (severity counts, all-host service inventory)
results/hongrecon.log
results/<target>/scans/    raw tool output + nmap XML
results/<target>/report/   index.html (searchable)  summary.md  summary.json (schema_version 2)  summary.prev.json
                           findings.txt  manual_commands.md  local.txt  proof.txt  cherrytree.ctd (--cherrytree)
                           inventory.csv (service inventory)  manifest.sha256 (evidence hashes, see --verify)
results/<target>/          commands.log  notes.md  loot/  exploit/
```

Metasploit: `db_import results/<target>/scans/*.xml` loads the nmap results directly.
Obsidian: open the `results/` folder as a vault; everything is plain Markdown.

## Repository layout

```
hongrecon/            application package
  compat.py           the platform differences (Windows development host vs Kali)
  plugindocs.py       generates docs/plugin-catalog.md from the config
  cli.py              arguments, two-stage parse
  config.py           strict config validation + layering
  scanner.py          orchestration
  runner.py           safe bounded subprocess execution
  targets.py          target parsing and scope guards
  nmapxml.py  report.py  models.py  privs.py  fsutil.py  ui.py
  data/plugins.json   shipped plugins
scripts/              install_kali.sh
tests/                pytest suite (no root or network needed)
docs/                 plugins.md, plugin-catalog.md, security.md
.github/workflows/    CI
```

## Documentation

- [Plugins and configuration](docs/plugins.md): plugin fields, options, config layers, scheduling
- [Plugin catalogue](docs/plugin-catalog.md): every shipped plugin and finding pattern (generated)
- [Security and performance design](docs/security.md)
- [Changelog](CHANGELOG.md)

## Development

```bash
python3 -m venv .venv && . .venv/bin/activate     # Kali blocks system-wide pip (PEP 668)
pip install -e ".[dev]"
python -m pytest
```

## License

[MIT](LICENSE). The software is provided without warranty; you are responsible for how you use it.

## Deliberately not included

Brute-force plugins, IPv6, browser screenshots (rendering hostile pages would expose your machine),
automatic `/etc/hosts` editing, and resuming a half-finished nmap scan.
Brute-force commands appear only as suggestions in `manual_commands.md`.
