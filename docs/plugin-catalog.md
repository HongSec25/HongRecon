# Plugin catalogue

Generated from `hongrecon/data/plugins.json` by `python -m hongrecon.plugindocs --write`. Do not edit by hand; edit the config and regenerate (a test checks this file is current).

66 plugins, 28 finding patterns.

## Plugins

| Plugin | Default | Runs on | Tool | Tags | What it does |
|--------|---------|---------|------|------|--------------|
| `whatweb` | on | https? | whatweb | default, safe, web | Fingerprint web technologies, frameworks and CMS (also flags WordPress/Joomla for the follow-up scanners). |
| `curl-headers` | on | https? | curl | default, safe, web | Fetch the front page with headers: server banner, cookies, redirects. |
| `curl-robots` | on | https? | curl | default, safe, web | Read robots.txt for hidden paths. |
| `curl-security-txt` | on | https? | curl | default, safe, web | Read /.well-known/security.txt for contacts and policy. |
| `nmap-http` | on | https? | nmap | default, safe, web | nmap HTTP scripts: common paths, title, headers, methods, robots, exposed .git, WebDAV. |
| `feroxbuster` | on | https? | feroxbuster | default, dirbuster, web | Quick directory brute force: small wordlist, php/html/txt, no recursion. Deeper: feroxbuster-deep. (heavy) |
| `feroxbuster-deep` | off | https? | feroxbuster | dirbuster, dirbuster-deep, slow, web | Slow, thorough directory brute force. Off by default: run it with --deep. (heavy) |
| `gobuster` | off | https? | gobuster | dirbuster-alt, web | Directory discovery with gobuster (alternative to feroxbuster; also its fallback). (heavy) |
| `ffuf` | off | https? | ffuf | dirbuster-alt, web | Directory discovery with ffuf (alternative; also a feroxbuster fallback). (heavy) |
| `dirsearch` | off | https? | dirsearch | dirbuster-alt, web | Directory discovery with dirsearch (alternative; also a feroxbuster fallback). (heavy) |
| `nikto` | off | https? | nikto | slow, web | Classic web server misconfiguration scanner (slow, noisy; off by default). (heavy) |
| `wpscan` | on | https?; after: WordPress detected | wpscan | cms, web | WordPress scan. Runs automatically, once per web service, after WordPress is detected. (heavy) |
| `joomscan` | on | https?; after: Joomla detected | joomscan | cms, web | Joomla scan. Runs automatically after Joomla is detected. (heavy) |
| `vhost-enum` | on | https? | gobuster | vhost, web | Virtual host discovery. Starts when a hostname is discovered, or with --vhost-enum.hostname. (heavy) |
| `sslscan` | on | https?, ldaps?, imap, pop3, smtp, ftp | sslscan | default, safe, tls | TLS protocols, ciphers and certificate for TLS-wrapped services. |
| `winrm-detect` | on | any service on 5985,5986 (tcp) | curl | default, safe, winrm | Probe /wsman on the standard WinRM ports (nmap often labels them plain http). |
| `nmap-smb` | on | smb | nmap | default, safe, smb | SMB OS discovery, protocols, signing, shares and users. |
| `enum4linux-ng` | on | smb on 139,445 | enum4linux-ng | default, safe, smb | Full SMB/RPC enumeration: users, groups, shares, password policy. (once per host) |
| `smbclient-list` | on | smb | smbclient | default, safe, smb | List SMB shares with a null session. (once per host) |
| `smbmap` | on | smb | smbmap | default, safe, smb | SMB share permissions with a null session. (once per host) |
| `nmap-ftp` | on | ftp | nmap | default, ftp, safe | FTP anonymous login, system type and bounce check. |
| `nmap-ssh` | on | ssh | nmap | default, safe, ssh | SSH algorithms, authentication methods and host keys. |
| `nmap-smtp` | on | smtp | nmap | default, safe, smtp | SMTP commands, open relay and NTLM info. |
| `nmap-pop3-imap` | on | pop3, imap | nmap | default, mail, safe | POP3/IMAP capabilities and NTLM info. |
| `dns-reverse` | on | dns | dig | default, dns, safe | Reverse lookup of the target address against its own DNS server. |
| `nmap-dns` | on | dns | nmap | default, dns, safe | DNS NSID and recursion check. |
| `dns-zone-transfer` | on | dns (tcp) | dig | default, dns, safe | AXFR against the target. Starts when a hostname is discovered, or with --dns-zone-transfer.domain. |
| `dnsrecon` | on | dns (tcp) | dnsrecon | dns, safe | Standard DNS enumeration. Starts when a hostname is discovered, or with --dnsrecon.domain. (once per host) |
| `onesixtyone` | on | snmp (udp) | onesixtyone | default, safe, snmp | Find valid SNMP community strings. |
| `snmpwalk` | on | snmp (udp) | snmpbulkwalk | default, safe, snmp | Walk the SNMP tree with snmpbulkwalk. |
| `ldap` | on | ldaps? | nmap | default, ldap, safe | LDAP root DSE and base search (reveals the domain name). |
| `ldapsearch-base` | on | ldap | ldapsearch | default, ldap, safe | List LDAP naming contexts anonymously. |
| `nmap-mysql` | on | mysql | nmap | db, default, safe | MySQL info and empty-password check. |
| `nmap-mssql` | on | mssql | nmap | db, default, safe | MSSQL info, NTLM info and empty-password check. |
| `nmap-postgres` | on | postgres | manual only | db, default, safe | Manual commands only: the port scan already identifies the PostgreSQL version. |
| `nmap-redis` | on | redis | nmap | db, default, safe | Redis info via nmap. |
| `redis-cli-info` | on | redis | redis-cli | db, default, safe | Redis INFO without authentication. |
| `nmap-mongodb` | on | mongodb | nmap | db, default, safe | MongoDB info and database list. |
| `nmap-memcached` | on | memcached | nmap | db, default, safe | Memcached info. |
| `nmap-rdp` | on | rdp | nmap | default, rdp, safe | RDP NTLM info (host and domain names) and encryption settings. |
| `nfs-showmount` | on | nfs, rpc | showmount | default, nfs, safe | List NFS exports. (once per host) |
| `nmap-nfs` | on | nfs, rpc | nmap | default, nfs, safe | NFS export listing, file listing and stats. |
| `rpcinfo` | on | rpc | rpcinfo | default, rpc, safe | List RPC services registered with the portmapper. (once per host) |
| `rpcclient-null` | on | msrpc on 135,139,445 | rpcclient | default, rpc, safe | RPC null session: server info, users and groups. (once per host) |
| `smbclient-auth` | on | smb | smbclient | auth, safe, smb | Authenticated share listing. Only runs with --username and --password-file. (needs creds, once per host) |
| `smbmap-auth` | on | smb | smbmap | auth, safe, smb | Authenticated share permissions. Only runs with --username and --password-file. (needs creds, once per host) |
| `rpcclient-auth` | on | msrpc on 135,139,445 | rpcclient | auth, rpc, safe | Authenticated RPC enumeration. Only runs with --username and --password-file. (needs creds, once per host) |
| `nmap-telnet` | on | telnet | nmap | default, safe, telnet | Telnet NTLM info and encryption support. |
| `nmap-vnc` | on | vnc | nmap | default, safe, vnc | VNC protocol info and desktop title. |
| `nmap-ajp` | on | ajp | nmap | default, safe, web | AJP (Tomcat connector) authentication, headers and methods. |
| `rsync-list` | on | rsync | rsync | default, rsync, safe | List rsync modules. |
| `nmap-rsync` | on | rsync | nmap | default, rsync, safe | rsync module list via nmap. |
| `nmap-tftp` | on | tftp (udp) | nmap | default, safe, tftp | TFTP file name enumeration (UDP). (root) |
| `smbmap-recursive` | on | smb; after: SMB null/guest session | smbmap | default, safe, smb | Recursive share listing (depth 3); starts only after a null/guest session finding. (once per host) |
| `nmap-smb-ms17-010` | on | smb | nmap | default, safe, smb, vuln | Safe check for MS17-010 (EternalBlue); read-only, does not exploit. |
| `ftp-anon-list` | on | ftp; after: Anonymous FTP login allowed | curl | default, ftp, safe | List the files an anonymous FTP login can see; starts only after an anonymous-login finding. |
| `nmap-kerberos` | on | kerberos | manual only | default, kerberos, safe | Kerberos is usually a domain controller: no automatic check, suggests manual user enumeration. |
| `nmap-ntp` | on | ntp (udp) | nmap | default, ntp, safe | NTP info (system, version, time). (root) |
| `nmap-ipmi` | on | ipmi (udp) | nmap | default, ipmi, safe | IPMI version and the 'cipher zero' authentication check (read-only). (root) |
| `nmap-ike` | on | ike (udp) | nmap | default, ike, safe | IKE/IPsec VPN version and handshake info. (root) |
| `nmap-netbios-ns` | on | netbios-ns (udp) | nmap | default, safe, smb | NetBIOS name table: host name, domain and MAC. (root) |
| `elasticsearch-info` | on | https?, elasticsearch on 9200 (tcp) | curl | db, default, safe | Elasticsearch banner, cluster health and index list without authentication. |
| `elasticsearch-root` | on | https?, elasticsearch on 9200 (tcp) | curl | db, default, safe | Elasticsearch root document (version, cluster name). |
| `docker-api` | on | https?, docker on 2375 (tcp) | curl | default, docker, safe | Docker Engine API version on the unauthenticated TCP port (read-only GET). |
| `nmap-oracle` | on | oracle | nmap | db, default, safe | Oracle TNS listener version. |
| `nmap-rmi` | on | rmi | nmap | default, rmi, safe | Java RMI registry contents. |

## Finding patterns

| Finding | Severity | Confidence | Next step |
|---------|----------|------------|-----------|
| Anonymous FTP login allowed | high | confirmed | Browse and download with ftp/curl (ftp-anon-list shows the files); look for writable directories and credential files. |
| Script reports VULNERABLE | high | likely | Read the script output, then confirm product, version and CVE by hand before relying on it. |
| SMB null/guest session | medium | confirmed | Enumerate shares and users: smbclient -L, rpcclient, enum4linux-ng (their output is in scans/). |
| SMB signing disabled / not required | medium | confirmed | Note for the report; matters only if relaying is in scope and another condition allows it. |
| SMB share with write access | high | likely | List the share and check what a writable location is used for before touching anything. |
| robots.txt Disallow entry | info | confirmed | Visit each disallowed path. |
| Directory listing enabled | medium | likely | Browse the listing for backups, configs and source files. |
| SNMP community string answers | high | likely | Walk the whole tree (snmpbulkwalk): users, processes, installed software, cleartext credentials. |
| SMTP open relay | high | likely | Confirm with a manual test message to an address you control. |
| Risky HTTP methods | medium | likely | Check with curl -X OPTIONS and test whether uploads are really accepted (only where authorised). |
| NFS export visible | high | confirmed | Mount read-only first (mount -t nfs -o ro,nolock host:/export /mnt/x); check ownership and contents. |
| NFS export restricted to a network range | info | confirmed | Check whether your own VPN/lab address falls inside the range before ruling it out. |
| SSLv2/SSLv3 or weak protocol enabled | medium | likely | Confirm with sslscan or testssl.sh and include it in the report. |
| Zone transfer succeeded | high | confirmed | Read the full record list in scans/ and add interesting names with --hostname. |
| WordPress detected | info | possible | wpscan starts automatically; review plugin and theme versions. |
| Joomla detected | info | possible | joomscan starts automatically; review component versions. |
| WinRM endpoint responds | info | likely | - |
| Redis answers without authentication | high | confirmed | Review CONFIG and keys with redis-cli, and note the version. |
| MongoDB reachable without authentication | high | likely | List databases and collections read-only. |
| security.txt present | info | confirmed | - |
| Sensitive file reachable | high | possible | Fetch the file and confirm it is real content, not a soft 404. |
| Private key material in output | high | confirmed | Find which user and host it belongs to; keep it in loot/ and out of the report text. |
| Credential-like string in output | medium | possible | Verify by hand; field names and examples often match by accident. |
| phpinfo exposed | medium | likely | Note PHP version, disabled functions and file paths. |
| Admin or login panel found | info | possible | Check the product and version; try default credentials only where authorised. |
| Exposed .git repository | high | confirmed | Dump it with git-dumper, then read the history for credentials and source. |
| Elasticsearch answers without authentication | medium | confirmed | List indices with /_cat/indices?v and sample documents read-only. |
| Docker API exposed without authentication | high | confirmed | The Docker API answers unauthenticated: this is host-level control. Document it; do not start containers unless that is in scope. |
