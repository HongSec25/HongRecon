# Security and performance design

## Security

| Risk | Mitigation |
|------|-----------|
| Command / argument injection | No shell. Templates are split into argv first, then each token is formatted, so a value can never become extra arguments. Targets and option values starting with `-` are refused. Banner-derived values are reduced to a safe charset. |
| Typos scanning the wrong thing | Strict target parsing, `--max-hosts`, `--allow-public` for public IPs, `--scope` allowlist, `--exclude`. |
| Malicious or mistyped config | Strict schema, unknown keys and placeholders rejected, regexes compiled, ranges checked, plugin names restricted, world-writable files refused, `shell: true` needs `--allow-shell`. All errors are reported at once; `--check` validates without scanning. |
| Running everything as root | Via `sudo`, only nmap port scans (and plugins marked `root`) run as root; everything else drops to your user. Results are chowned back to you. |
| Hostile target output | Control and escape characters stripped everywhere, Markdown neutralised, line length and per-command output capped. |
| Runaway or orphaned tools | Own process group per command; timeouts and Ctrl+C kill the tree; scrubbed environment. |
| Loose permissions | `umask 077`, directories `0700`, symlinked output directories refused. |
| `--nmap-extra` conflicts | Output, input and port flags that would break scan handling are rejected. |
| Surprise host changes | HongRecon never edits `/etc/hosts`. Virtual hosts are sent as a `Host` header to the same IP. |
| Hostile redirects | Hostnames from `Location:` headers must be clean DNS names, never IPs or the target itself, capped at 6; they are only ever used as a header value. |
| Credential exposure | Password read from a file (not the command line), rejected if it starts with `-`, masked in logs, console, reports and JSON, never written into suggested commands. It is visible in `ps` while a tool runs, so use a single-user VM. |
| Hostile content in reports | The HTML report escapes all text and carries a CSP that blocks network access; CherryTree export strips XML-invalid characters. |
| Scans leaving the target | Tools that follow redirects can wander to other sites; whatweb is pinned to `--max-redirects=0`, and curl/feroxbuster/gobuster do not follow redirects by default. |
| Disk exhaustion | Per-command stdout cap, a `prlimit` size limit for files tools write themselves, and no command starts below `--min-free-mb` free disk. |
| Hijacked binaries run as root | Port scans and `root` plugins are refused if the program or its directory is not root-owned or is world-writable. |
| Password echoed by a tool | Masked inside output files as well, even when split across read chunks. |
| Tampered evidence | `report/manifest.sha256` hashes every tool-generated file; `--verify <target dir>` reports modified, missing and added files. Your own notes, loot and proof files are excluded. The scan summary prints the manifest's own SHA-256: note it, then `--verify <dir> --manifest-hash <sha256>` also detects someone editing the manifest together with the files (the manifest cannot vouch for itself). |
| Breaking exam rules by accident | `--exam` refuses banned tools/tags and shell plugins and requires `--scope`. |
| Authenticated tools run unprompted | They are skipped unless you supply credentials; no plugin brute-forces anything. |

## Performance

- Quick, full and UDP scans run concurrently; enumeration starts as soon as the quick scan's detail pass finishes.
- Separate pools for port scans, enumeration and heavy tools, with priority scheduling.
- `-n` (no DNS) for IP targets, `--max-retries 2` on wide scans, optional `--min-rate`, `--timing`.
- The quick scan uses an explicit top-N list from nmap's frequency table and the full scan excludes exactly
  that list, so no port is scanned twice and none can be missed.
- Detail scans start from nmap's live "Discovered open port" lines (batched for 3 s) instead of
  waiting for `-p-` to finish.
- `--max-per-target` keeps one fragile host from receiving every tool at once; profiles bundle the settings.
- Chunked, buffered output streaming; plugins with huge output can set `"scan_output": false`.
- `--resume` skips commands that finished in a previous run.
