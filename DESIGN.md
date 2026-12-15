# mybootstrap design

## Goal

One repeatable console/VNC bootstrap for fresh Ubuntu servers, initially Contabo Storage VPS, without depending on Gitea or other internal services. SysApps takes over after the machine reaches the verified post-reboot checkpoint.

## Interactive inputs

Base inputs are intentionally short:

1. server FQDN/subdomain (`x.y.z` form),
2. final SSH port (`>1000`),
3. Samba password for `dvestezar` (hidden + confirmation).

Optional sections then ask whether to import/configure OpenVPN and backup CIFS. Backup credentials are requested only when the optional CIFS client is actually configured.

## Ordered apply

1. Preflight current Ubuntu/SSH/UFW/AppArmor/SysApps state.
2. `apt update`; install MC and diagnostic prerequisites.
3. Disable automatic APT/unattended update timers/services while preserving manual APT.
4. Generate `cs_CZ.UTF-8`, set `Europe/Prague`, configure/verify Chrony NTP.
5. Set the validated FQDN and `/etc/hosts`; query public DNS A/AAAA with `dig` (bypassing the local hosts-file mapping) and compare it with local global addresses.
6. Ensure root login shell is Bash.
7. On Contabo, offer `enable_ipv6` only when the helper exists and global IPv6 is absent; mark reboot required.
8. Install cleaned MC root menu/panels and fast local-only MOTD. Old hardcoded `/root/scripty`, PHP/Apache/MySQL restart items and network MOTD news are removed.
9. Install the latest valid immutable SysApps release into `/opt/sys_apps` using official `setup.sh --no-run` if SysApps is absent.
10. Optional OpenVPN: install without starting a vendor default daemon, discover installed client templates through `systemctl list-unit-files`, capture one plaintext/base64 clipboard paste in hidden raw-terminal mode, auto-finish after paste idle, restore echo, print a secret-safe profile summary and normalized SHA-256, then offer Y=use / N=retry / Q=bypass. OpenVPN itself selects the tun/tap device; bootstrap only detects the resulting interface deterministically (new device, explicit profile dev, unit journal, or sole tunnel) for downstream Samba/UFW/CIFS policy. Ambiguity is an error, never a manual interface-selection prompt.
11. Samba administrator share: only when OpenVPN was not bypassed, create/lock Unix `dvestezar` with nologin, set Samba password via stdin, ensure no Samba `root` principal, bind TCP/445 only to loopback + the automatically verified VPN interface/network, add systemd dependency on VPN, and prove `[root]` authentication locally with `smbclient`. AppArmor remains enabled.
12. Optional backup CIFS: preserve compatible existing state, use root-only credentials, systemd automount + VPN dependency, optionally test both shares. Ubuntu 18 gets a bounded pre-VPN shutdown guard.
13. Final pre-reboot only: add root public SSH key, set root key-only SSH and selected port, validate sshd/socket config, configure UFW without reset, remove broad public port-22 rules, and add Samba 445 only on VPN when present.
14. Explicit reboot confirmation.
15. `postcheck.py` verifies the final runtime state; VNC remains recovery until it passes.

## Deliberate security decisions

- `[root]` over Samba is intentionally privileged and therefore VPN-only with three layers: Samba bind, Samba source allowlist, and UFW interface/CIDR restriction.
- The historical `ntlm auth = yes` from an old Samba config is **not** copied. It can weaken authentication (including legacy NTLM). Modern SMB2/3 + current Windows must be tested first; if a real compatibility issue remains, fix the narrow cause rather than globally enabling legacy auth.
- AppArmor is not disabled. Current Ubuntu Samba packaging can generate share rules on service restart; bootstrap also verifies the root share through `smbclient` so confinement problems surface before reboot.
- No secrets are stored in `/var/lib/mybootstrap/state.json`.
- No independent iptables/nftables manager is introduced; UFW remains authoritative.

## Version support

The source uses Python 3.6-compatible language syntax and standard library only so Ubuntu 18.04 can execute the bootstrap. OS behavior is detected from capabilities/units where practical; version-specific behavior is kept only for the known Ubuntu 18 CIFS shutdown guard.
