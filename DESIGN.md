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
10. Optional OpenVPN: install without starting a vendor default daemon, discover installed client templates through `systemctl list-unit-files`, capture one plaintext/base64 clipboard paste in hidden raw-terminal mode, auto-finish after paste idle, restore echo, print a secret-safe profile summary and normalized SHA-256, then offer Y=use / N=retry / Q=bypass. Persist ownership (profile/unit/path/hash/status) immediately after writing the managed config. On rerun, an unchanged active managed unit is not re-imported or restarted; only its runtime/interface/address is verified. Existing files not proven by state are treated as unmanaged/out-of-band and require explicit adopt/reimport/bypass. Before a required start/restart snapshot tun/tap/ovpn interfaces, then enable/start the unit, verify systemd active, diff the interface snapshot, verify the detected interface address, and pass that verified interface to Samba/UFW/CIFS. Ambiguity is an error, never a manual interface-selection prompt.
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


## Runtime observability and ownership

- Persistent logging: bootstrap and postcheck create root-only logs under `/var/log/mybootstrap/`. High-level progress is printed to VNC and mirrored to the log; command vectors, return codes and bounded stdout/stderr are logged centrally by `run()`.
- Secret boundary: command stdin is never logged. OpenVPN profile bodies, private keys, Samba passwords and CIFS credentials must never be written to state or logs.
- State ownership: `/var/lib/mybootstrap/state.json` is the authoritative record of resources managed by this bootstrap. Discovery may verify runtime state, but must not silently claim unrelated manually created profiles/services.
- OpenVPN lifecycle status uses at least `configured` and `active_verified`; the normalized profile SHA-256 is persisted before service start so a failed start remains attributable on the next run.


## OpenVPN readiness

- The bootstrap snapshots tunnel-like interfaces as name -> ifindex before a required start/restart. Reusing the same name with a new ifindex is treated as a recreated interface.
- systemd active is process readiness, not tunnel readiness. After the unit becomes active, bootstrap waits up to 120 seconds for a deterministically attributable tun/tap/ovpn interface with an assigned address.
- This separate wait intentionally covers profiles that first attempt one address family and only later establish the tunnel over another one.
- A profile name already owned by state is reused without asking again. An unchanged active managed profile is never re-imported or restarted.


## Samba split and final root SSH verification

- Ubuntu 20+ uses an explicit Samba include for `smb.conf.d/000_init_dvestezar_access.conf`; Ubuntu 18 retains the single-file configuration. `testparm` must resolve the root share before smbd starts.
- Samba systemd startup waits up to 120s for the previously verified VPN interface and IPv4 network, not merely for the OpenVPN unit to become active. Listener verification must include a VPN address, not only loopback.
- Preflight reports root public-key presence and root ownership/permissions. Final access imports the bundled public key only when needed, preserves other authorized keys, and checks read-back before SSH/UFW cut-over. Postcheck uses the same verifier.
- Confidential subprocess input uses the standard-library input argument alone; both output streams are omitted from persistent logs and failure messages when confidential stdin is supplied.

## Samba AppArmor integration

The packaged smbd profile may permit `/etc/samba/*` but not nested configuration files. For the split layout, add the exact managed configuration path with read-only permission in `local/usr.sbin.smbd`, preserve existing site rules, verify the expected include, and reload the installed profile before starting smbd. Restore the original local file on parser failure. Keep the vendor profile and generated share rules unchanged. Do not disable or relax AppArmor. Collect bounded smbd status, journal, Samba log and relevant kernel denials on start failure.

## Samba point-to-point binding

Samba 4.23.6 `source3/lib/interface.c` rejects probed interfaces without broadcast/loopback flags. Use an explicit verified IPv4 host/prefix, not the network address or tun device name. Never substitute wildcard binding. Persist the actual host/prefix in state, require that exact assignment at service startup and postcheck, and reject boundary addresses rather than invent a broader mask. Require a listener at that address and no other non-loopback listener; authenticate using the VPN address. On listener/authentication failure request stop/disable and report diagnostics. A changed VPN assignment requires rerunning bootstrap; no unmanaged dynamic configuration rewriting.

## CIFS stacked mount verification

Query the exact mountpoint with raw, line-oriented `findmnt` output. Ignore autofs records when identifying the real filesystem, reject multiple real filesystems, and distinguish probe errors from absent mounts. Do not traverse an existing automount while checking whether a directory is empty. Explicit verification accesses the target directory without listing backup filenames, uses a timeout longer than the configured mount timeout, and verifies the exact CIFS source. Preserve existing compatible fstab, credentials and mounts.
