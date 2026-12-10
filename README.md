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
```

Python 3.9+, standard library only, Linux only.

### External tools

Only `nmap` is required. Everything else is optional: a plugin whose program is missing is skipped, and
`--check` prints one `sudo apt install ...` line for whatever is missing.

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

# exam: refuses banned tools, requires a scope, then check later that nothing was altered
sudo python3 -m hongrecon 10.10.10.0/24 --exam --scope 10.10.10.0/24
python3 -m hongrecon --verify results/10.10.10.5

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
can rank your own patterns too.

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
results/index.html  summary.json        overview of all targets
results/hongrecon.log
results/<target>/scans/    raw tool output + nmap XML
results/<target>/report/   index.html (searchable)  summary.md  summary.json  summary.prev.json
                           findings.txt  manual_commands.md  local.txt  proof.txt  cherrytree.ctd (--cherrytree)
                           manifest.sha256 (evidence hashes, see --verify)
results/<target>/          commands.log  notes.md  loot/  exploit/
```

Metasploit: `db_import results/<target>/scans/*.xml` loads the nmap results directly.
Obsidian: open the `results/` folder as a vault; everything is plain Markdown.

## Repository layout

```
hongrecon/            application package
  cli.py              arguments, two-stage parse
  config.py           strict config validation + layering
  scanner.py          orchestration
  runner.py           safe bounded subprocess execution
  targets.py          target parsing and scope guards
  nmapxml.py  report.py  models.py  privs.py  fsutil.py  ui.py
  data/plugins.json   shipped plugins
scripts/              install_kali.sh
tests/                pytest suite (no root or network needed)
docs/                 plugins.md, security.md
.github/workflows/    CI
```

## Documentation

- [Plugins and configuration](docs/plugins.md): plugin fields, options, config layers, scheduling
- [Security and performance design](docs/security.md)
- [Changelog](CHANGELOG.md)

## Development

```bash
python3 -m pip install -e ".[dev]"
python3 -m pytest
```

## License

[MIT](LICENSE). The software is provided without warranty; you are responsible for how you use it.

## Deliberately not included

Brute-force plugins, IPv6, browser screenshots (rendering hostile pages would expose your machine),
automatic `/etc/hosts` editing, and resuming a half-finished nmap scan.
Brute-force commands appear only as suggestions in `manual_commands.md`.
