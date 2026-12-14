# mybootstrap

Console-first bootstrap for fresh Ubuntu servers, including Contabo. It is designed to be run from a local/VNC console; SysApps owns ongoing management after provisioning.

## Current scope

- Ubuntu 18.04+ preflight and base package setup
- MC root menu/panels and a fast local-only MOTD
- locale `cs_CZ.UTF-8`, timezone `Europe/Prague`, chrony/NTP check
- FQDN/hosts and DNS diagnostics
- automatic APT timers/unattended upgrades disabled (manual APT remains available)
- AppArmor intentionally left enabled
- optional Contabo `enable_ipv6` helper when present
- stable tagged SysApps install to `/opt/sys_apps`
- optional OpenVPN 2.x onefile client import (plaintext or base64)
- Samba `dvestezar` administrator account with optional root-equivalent share bound to verified VPN only
- optional CIFS backup automounts, with Ubuntu 18 shutdown guard
- root SSH public key + non-22 port + UFW applied only in the final pre-reboot phase

## Run

On a fresh VPS from VNC/console:

```bash
git clone https://github.com/dvestezarzlkl/mybootstrap.git /root/mybootstrap
cd /root/mybootstrap
python3 bootstrap.py
```

The script asks for at least:

- server FQDN
- SSH port (>1000)
- Samba password for `dvestezar`

OpenVPN and backup CIFS are optional. OpenVPN onefile profiles are pasted interactively and are stored only under `/etc/openvpn`, mode 0600. Secrets are never committed by this project.

The first production run should remain on VNC until post-reboot SSH/VPN/Samba checks pass.

See `DESIGN.md` for the acceptance and safety contract.
