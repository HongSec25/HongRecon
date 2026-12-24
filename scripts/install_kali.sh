#!/usr/bin/env bash
# Installs the external tools HongRecon's plugins call. Run on Kali.
set -e
sudo apt update
sudo apt install -y nmap whatweb curl feroxbuster gobuster ffuf dirsearch nikto wpscan joomscan \
    sslscan enum4linux-ng smbclient smbmap onesixtyone snmp ldap-utils nfs-common rpcbind \
    dnsutils dnsrecon redis-tools rsync evil-winrm proxychains4 seclists python3 python3-venv
echo "Done. Test with: python3 -m hongrecon --check"
echo "To run the unit tests (Kali blocks system-wide pip, so use a venv):"
echo "  python3 -m venv .venv && . .venv/bin/activate && pip install -e '.[dev]' && python -m pytest -q"
echo "Scans: run from a normal user with sudo, e.g.  sudo .venv/bin/python -m hongrecon <target>"
