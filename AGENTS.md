# mybootstrap agent contract

## Purpose and authority

`mybootstrap` is a public, standalone, one-time Ubuntu VPS bootstrap. It is intentionally usable before the private/internal infrastructure is available. After bootstrap, ongoing host administration belongs to SysApps; do not turn this repository into a second fleet manager.

Canonical repository: `dvestezarzlkl/mybootstrap` on GitHub. Durable project identity: `memory.issueIdentity = mybootstrap.server-provisioning`.

## Python contract (hard gate)

- Production code must remain compatible with the stock Python 3.6 language level available on Ubuntu 18.04 unless the support floor is explicitly changed.
- Standard library only. Do not introduce pip/venv dependencies into the bootstrap itself.
- Every production Python module, class and function must have meaningful inline pydoc/docstrings.
- Every production function argument and return value must be type-annotated. Use `typing.List`, `Dict`, `Optional`, etc. rather than syntax unavailable on Python 3.6.
- Keep modules capability-focused (`common`, `system`, `openvpn`, `samba`, `cifs`); do not collapse the project into one monolithic script.
- Never use `shell=True` or interpolate operator input into a shell command.
- `tests/test_quality.py` is mandatory and must keep enforcing Python 3.6 grammar plus documentation/type coverage.

## Security and runtime contract

- Expected execution path is local/Contabo VNC console as root. Preserve VNC as recovery until post-reboot checks pass.
- Secrets never enter Git, argv, logs, state JSON, documentation, or test fixtures. OpenVPN onefile contents and passwords are local-only. Public SSH keys are not secrets.
- Apply root SSH key, final non-22 port and firewall only in the final pre-reboot stage. Do not restart ssh/ssh.socket earlier.
- Do not reset an existing firewall. UFW is the firewall authority; detect unsafe conflicts and stop rather than silently overwrite them.
- Samba `[root]` is root-equivalent access. It is allowed only with `dvestezar`, `force user/group = root`, verified OpenVPN binding, `bind interfaces only = yes`, Samba source allowlist, and UFW TCP/445 restricted to the same VPN interface/CIDR. Never create a Samba `root` principal.
- AppArmor stays enabled. Verify Samba access instead of disabling AppArmor to make a share work.
- OpenVPN imports a user-generated self-contained onefile client profile into the installed OpenVPN systemd layout, mode 0600. Pasted profile content must not echo on VNC.
- Backup CIFS preserves existing compatible config. Never automatically unmount a live filesystem merely to normalize configuration. Ubuntu 18 may use the bounded shutdown guard; newer systems rely on systemd automount/dependencies.
- `enable_ipv6` is a Contabo vendor helper: only offer it if present and IPv6 is not already active. Contabo requires reboot after it.
- Automatic APT/unattended upgrades are disabled by bootstrap policy; manual `apt update/upgrade` capability remains available.
- No automatic reboot without an explicit operator confirmation.

## SysApps boundary

- Install SysApps only when `/opt/sys_apps` is absent.
- Install an immutable valid `sys-apps-v*` release tag and verify `release.json`; never provision from moving `main`.
- Use official `setup.sh --no-run`; do not patch SysApps source here.
- Existing valid SysApps checkouts are preserved.

## Verification

Before publishing a code change:

1. `python3 -m compileall -q bootstrap.py postcheck.py mybootstrap tests`
2. `python3 -m unittest discover -s tests -v`
3. quality gate passes for Python 3.6 grammar, pydoc and typing
4. no secrets or private keys in the diff
5. GitHub Actions passes on the published commit
6. do not claim target/runtime verification until the real VPS postcheck has run

Every meaningful remote ChatGPT change ends as a verified GitHub commit on the agreed branch. A remote commit is not deployment proof.


## Runtime state/logging contract

- `/var/lib/mybootstrap/state.json` is non-secret ownership state. Do not infer ownership of unrelated system resources merely because they exist.
- Managed OpenVPN state must include profile name, unit, config path, normalized config SHA-256 and lifecycle status. A matching active managed unit must not be re-imported or restarted on rerun.
- Persistent logs live under `/var/log/mybootstrap/` and must remain useful for post-mortem diagnosis without containing secrets.
- Never log subprocess stdin or OpenVPN private/profile bodies, Samba passwords, CIFS credentials, private SSH material, tokens or equivalent secrets.
- Long-running bootstrap phases must emit bounded human-readable progress to the console and log so VNC users can distinguish waiting from a hung process.
