# mybootstrap

Current bootstrap version: **0.2.4**.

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
- FQDN and public-DNS diagnostic (direct public resolver query, not local hosts/NSS),
- automatic APT/unattended updates disabled (manual APT remains available),
- AppArmor kept enabled,
- optional Contabo `enable_ipv6` helper,
- cleaned MC menu and fast local-only MOTD,
- latest immutable stable SysApps release in `/opt/sys_apps`,
- optional OpenVPN onefile client import (single-paste capture, secret-safe profile summary + SHA-256, Y=use / N=retry / Q=bypass, state-owned idempotent reruns, delayed tunnel-readiness verification),
- VPN-only root-equivalent Samba `[root]` share using `dvestezar`,
- optional VPN-dependent backup CIFS automounts and Ubuntu 18 shutdown guard,
- final root SSH public key + non-22 port + UFW cut-over immediately before reboot,
- post-reboot verification.

See [DESIGN.md](DESIGN.md) for invariants and [AGENTS.md](AGENTS.md) for development rules.

## Development quality gate

Production Python is standard-library-only, Python 3.6 syntax compatible, fully function-typed, and documented inline. CI rejects missing function docstrings/annotations and `shell=True`.

Current status: source/unit/static verification is automated. A specific server is not considered deployed until its real `postcheck.py` has passed.


## Runtime state and logs

- Non-secret managed state is stored in `/var/lib/mybootstrap/state.json` (0600).
- OpenVPN ownership is identified by profile name, config path, systemd unit and normalized SHA-256. A matching active profile is verified and reused without re-import or restart.
- Existing OpenVPN files that do not match state are treated as unmanaged/out-of-band and require an explicit adopt/reimport/bypass decision.
- Persistent install/postcheck logs are written under `/var/log/mybootstrap/`; command stdin and imported OpenVPN/Samba/CIFS secrets are never logged.


### Samba and root SSH provisioning

Ubuntu 20+ keeps the VPN-bound Samba globals in `/etc/samba/smb.conf` and explicitly includes `/etc/samba/smb.conf.d/000_init_dvestezar_access.conf` for the administrator share. Ubuntu 18 retains the single-file layout. A bounded systemd pre-start helper waits for an address in the verified VPN network. Root SSH public-key presence is checked in preflight, imported only in the final access stage, and verified again after writing and reboot.

For split Samba configuration, bootstrap adds only the managed share configuration's read rule to the existing AppArmor local include and reloads the packaged profile. AppArmor stays enforced; no broad filesystem exceptions are introduced. A failed smbd start reports service, Samba and recent kernel audit diagnostics.

Samba uses the verified VPN **host address/prefix**, not a tun device name or network address: Samba excludes non-broadcast interfaces during normal discovery. The systemd guard checks that exact address on the same tunnel before startup. If a later VPN assignment changes, Samba fails closed; rerun bootstrap to refresh its managed address. Verification requires a real VPN listener and authenticates against it. Subnet-boundary addresses (including /31 and /32) are currently rejected rather than widening the bind configuration.

CIFS verification handles systemd autofs and the real CIFS filesystem appearing together in `findmnt`. Reruns preserve live mounts and idle automounts without traversing them. Explicit access tests check the mounted source and do not list backup directory contents in installation logs.
