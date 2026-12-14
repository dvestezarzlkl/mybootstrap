# mybootstrap

Public console-first bootstrap for fresh Ubuntu VPS installations. It is intended for a local/VNC root console and hands ongoing server management to SysApps after provisioning.

## Run

```bash
apt-get update && apt-get install -y git
git clone https://github.com/dvestezarzlkl/mybootstrap.git /root/mybootstrap
cd /root/mybootstrap
python3 bootstrap.py
```

Keep the VNC console open through the first reboot. After reboot:

```bash
cd /root/mybootstrap
python3 postcheck.py
```

The bootstrap asks first for the server FQDN, final SSH port, and Samba password for `dvestezar`. OpenVPN onefile import and backup CIFS are optional sections.

## What it configures

- base APT packages and Midnight Commander root configuration,
- Czech UTF-8 locale, Prague timezone, Chrony/NTP verification,
- FQDN and DNS diagnostic,
- automatic APT/unattended updates disabled (manual APT remains available),
- AppArmor kept enabled,
- optional Contabo `enable_ipv6` helper,
- cleaned MC menu and fast local-only MOTD,
- latest immutable stable SysApps release in `/opt/sys_apps`,
- optional OpenVPN onefile client import (plaintext/base64 single-paste capture, hidden only during paste, visible byte/line progress and confirmation),
- VPN-only root-equivalent Samba `[root]` share using `dvestezar`,
- optional VPN-dependent backup CIFS automounts and Ubuntu 18 shutdown guard,
- final root SSH public key + non-22 port + UFW cut-over immediately before reboot,
- post-reboot verification.

See [DESIGN.md](DESIGN.md) for invariants and [AGENTS.md](AGENTS.md) for development rules.

## Development quality gate

Production Python is standard-library-only, Python 3.6 syntax compatible, fully function-typed, and documented inline. CI rejects missing function docstrings/annotations and `shell=True`.

Current status: source/unit/static verification is automated. A specific server is not considered deployed until its real `postcheck.py` has passed.
