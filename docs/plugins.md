# Plugins and configuration

Plugins are JSON, not code. The shipped set is `hongrecon/data/plugins.json`.

The generated list of every shipped plugin and pattern is in [plugin-catalog.md](plugin-catalog.md).
Give every plugin a one-line `description`: it feeds `--list-plugins`, the console's `search` / `info`
and the catalogue (a test fails if the catalogue is out of date; run `python -m hongrecon.plugindocs --write`).

A plugin whose command does not contain `{port}` is **host-wide** (`smbmap`, `enum4linux-ng`,
`showmount`, `rpcinfo`, ...): running it for a second port of the same service would repeat the identical
command, so it runs once per host (once per domain or virtual host where those apply). Set `"per_port": true`
to override that. The catalogue marks these plugins "once per host".

Each plugin run has a unique name (`<proto>_<port>_<plugin>[_vh-<host>][_dom-<domain>]`) and the scanner
refuses to start a name twice, so overlapping discovery paths (redirect, certificate, zone transfer, a
`--hostname`) cannot launch the same check again.

## Config layers

Later layers override earlier ones; a plugin with the same `name` is **replaced**.

1. `hongrecon/data/plugins.json` (shipped)
2. `~/.config/hongrecon/user.json` (optional, your personal tweaks)
3. every `*.json` in each `--add-plugins-dir DIR`

All layers go through the same validation. `--check` lists the layers that were loaded.

## Plugin example

```json
{
  "name": "my-check",
  "services": ["^https?$"],
  "negative_services": ["^http-rpc"],
  "ports": [8080],
  "proto": "tcp",
  "require_ssl": false,
  "tags": ["web", "safe"],
  "enabled": true,
  "priority": 5,
  "heavy": false,
  "root": false,
  "scan_output": true,
  "max_target_instances": 1,
  "max_global_instances": 4,
  "options": {
    "path": {"type": "str", "default": "/admin", "help": "path to request"},
    "depth": {"type": "int", "default": 2, "min": 1, "max": 10},
    "mode":  {"type": "choice", "choices": ["fast", "slow"], "default": "fast"}
  },
  "requires": ["path"],
  "command": "curl -sk {scheme}://{address}:{port}{opt_path}",
  "timeout": 120,
  "manual": ["hydra ... {address}"]
}
```

| Field | Meaning |
|-------|---------|
| `services` / `negative_services` | regexes on the normalised service name; one `services` match required, no `negative_services` match |
| `ports`, `proto` | restrict to ports / protocol (all given conditions must match) |
| `require_ssl` | `true` only TLS-wrapped services, `false` only plain ones |
| `priority` | 0 runs first, 9 last when slots are scarce |
| `heavy` | counts against `--max-heavy` (large brute forcers) |
| `root` | needs raw sockets; runs as root (only when started via sudo) |
| `scan_output` | `false` skips pattern matching for very chatty tools |
| `max_target_instances` / `max_global_instances` | cap concurrent copies per target / overall |
| `options` | become `--<plugin>.<option>` flags, available as `{opt_<name>}`. A `str` option with `"auto": "domain"` that is also in `requires` is filled from discovered hostnames |
| `requires` | option names that must be non-empty, otherwise the plugin is skipped with a hint |
| `manual` | commands written to `manual_commands.md`, never executed |
| `quiet_ok` | `true` when printing nothing is a normal result (a vulnerability check on a patched host); the plugin is then not listed under "check these" |
| `per_port` | `true` to run once per port even though the command never uses `{port}` (see below) |
| `triggered_by` | pattern descriptions; the plugin runs only after such a finding on that service (see below) |
| `vhosts` | re-run once per virtual host, using `{host}` / `{hosthdr}` (see below) |
| `needs_creds` | only runs when `--username` and `--password-file` are given |
| `finds_names` | `dns-records` or `vhost-scan`: subdomains in the output get the web checks (needs an option with `"auto": "domain"`) |

Placeholders: `{address} {port} {proto} {service} {scheme} {scandir} {outdir} {loot} {prefix}
{name} {product} {version} {threads} {host} {hosthdr} {username} {password} {domain}
{wl_<wordlist>} {opt_<option>}`. Anything else is a config error.

## Profiles

Named bundles of CLI defaults under `"profiles"` in the config. Flags you type still override them.

```json
"profiles": {
  "gentle": {"max_scans": 3, "max_per_target": 2, "timing": 2, "no_udp": true, "exclude_tags": ["dirbuster", "slow"]}
}
```

Allowed settings: `max_scans max_port_scans max_targets max_per_target max_heavy min_rate timeout
top_ports udp_ports timing threads` (integers in range), `no_udp no_full` (booleans), `tags
exclude_tags` (lists). Anything else is a config error. Shipped: `gentle`, `ctf`, `thorough`.

## Exam mode

`--exam` refuses to start when a selected plugin uses a banned tool or tag, or is a shell plugin,
and it requires `--scope`. Defaults are conservative; override them in the config and check your
own exam guide:

```json
"exam": {"banned_tools": ["msfconsole", "sqlmap"], "banned_tags": ["exploit", "bruteforce"]}
```

## Finding-triggered plugins

A plugin with `"triggered_by": ["WordPress detected"]` is skipped during normal dispatch. When any
tool output on a service matches the pattern with that description, the plugin starts for that one
service (once). Shipped examples: `wpscan`, `joomscan`. `--only wpscan` runs it everywhere instead;
`--no-triggers` disables triggering and keeps those plugins from running.

## Virtual hosts

- `--hostname box.htb` (or `IP=box.htb`) registers a name by hand.
- Each web service gets one extra request; a redirect to a hostname registers that name too
  (at most 6 per target, clean DNS names only, never IPs).
- Plugins with `"vhosts": true` run once more per name. The connection still goes to the target IP,
  so there is no DNS lookup and no `/etc/hosts` change. `{host}` is the bare name; for normal runs it
  equals `{address}`. The curl checks use `--connect-to ::{address}:{port}` with `{host}` in the URL,
  which also sends the name as TLS SNI; the other tools send it only as `-H {hosthdr}`.
- Subdomains from `dns-zone-transfer`, `dnsrecon` and `vhost-enum` are registered the same way,
  within the same limit.
- Any plugin whose output is scanned (`scan_output`, the default) can reveal names: `ssl-cert`
  common/alternative names, `FQDN` / `DNS_Computer_Name` / `DNS_Domain_Name` / `dnsHostName` lines and
  nmap's `Did not follow redirect to ...`. Each name is acted on once, must be a clean dotted DNS name
  (never an IP, `localhost` or our own address) and counts toward the same limits. They appear under
  `hostnames` in `summary.json` and in both reports. `--no-vhost-discovery` switches all of this off.

## Findings

Findings come from `patterns` in the config. A pattern is
`{"description", "regex", "severity", "once", "confidence"}`:

| Key | Values |
|-----|--------|
| `severity` | `high`, `medium`, `info` (default `info`) |
| `confidence` | `confirmed` the tool's own output proves it; `likely` (default); `possible` a hint that needs a manual look |
| `once` | report once per port, whatever the line says |
| `advice` | optional text (up to 400 characters): what to do next by hand; shown under "Next steps" in the reports |

A regex match is not a verified vulnerability: use `confirmed` only when the matched line is the
tool stating the fact (for example nmap's `Anonymous FTP login allowed`), and `possible` for matches
that are guesses from text (a file name, the word `password`).

When another tool reports a `once` finding that was already recorded for the same port, it is not
listed twice: it is attached as `also_seen_in`, and if its tool family differs (`nmap-*` is one family,
`enum4linux-ng` another) confidence rises one step (`possible` -> `likely` -> `confirmed`).

In `summary.json` (`schema_version` 2) each finding has `severity`, `confidence`, `source`,
`description`, `text`, `evidence` (the scan whose output file `scans/<evidence>.txt` holds the line)
and `port`. The Markdown and HTML reports link the evidence file. Findings are ordered by severity,
then confidence.

## Credentials

`--username`, `--password-file` and `--domain` fill `{username}`, `{password}` and `{domain}`.
Plugins using them should set `"needs_creds": true`. The password is masked as `****` in
`commands.log`, the console, reports and `summary.json`, and shown as `<password>` in suggested
commands. It is still visible in the process list while a tool runs. Nothing is ever brute-forced.

## Tag selection

`--tags` takes groups: a plugin runs if it has **all** tags of **any** group.
`--tags web+safe,smb` means (web AND safe) OR smb. `--exclude-tags` uses the same syntax.

## Scheduling

- Port scans have their own pool (`-mp`, default 5) so they never starve enumeration (`-m`, default 10).
- Inside each pool the lowest priority number goes first (quick `curl` checks before `nikto`).
- Quick TCP, then the `-sV -sC` detail scan, then plugins start while the full `-p-` scan is still running.
- `--target-timeout` stops one slow target without ending the run; partial results are kept.

## Version notes (banner-guided hints)

`"version_notes"` in the config maps the product and version nmap reports to advice. Nothing is run: the notes
appear in the console summary, `manual_commands.md`, `index.html` and `summary.json` (`version_notes`).

```json
"version_notes": [
  {"product": "^ProFTPD", "version": "^1\\.3\\.[0-5]",
   "note": "ProFTPD 1.3.x up to 1.3.5: check whether mod_copy is enabled (CVE-2015-3306)."}
]
```

- `product` and `version` are regular expressions (`product` ignores case; `version` is optional).
- `note` is at most 300 characters. A bad regex or an unknown key makes the config fail to load.
- A note only says what to check. Confirm the version and whether the service is exposed by hand.
- JSON files in a directory given with `--add-plugins-dir` can add their own notes.

