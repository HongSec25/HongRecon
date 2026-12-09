#!/usr/bin/env bash
# Installs the external tools HongRecon's plugins call. Run on Kali.
set -e
sudo apt update
sudo apt install -y nmap whatweb curl feroxbuster gobuster ffuf dirsearch nikto wpscan joomscan \
    sslscan enum4linux-ng smbclient smbmap onesixtyone snmp ldap-utils nfs-common rpcbind \
    dnsutils dnsrecon redis-tools rsync evil-winrm proxychains4 seclists python3
echo "Done. Test with: python3 -m hongrecon --check"
