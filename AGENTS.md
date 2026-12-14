# mybootstrap

Canonical repository: dvestezarzlkl/mybootstrap (GitHub). The initial standalone bootstrap development branch is `main`; subsequent consequential changes should be reviewed before production use.

- Only for clean Ubuntu/Debian-like VPS provisioning, from a local console/VNC. No source changes to SysApps; use its official release/setup procedure.
- Standard-library Python only; no shell interpolation of operator input. Read-only by default; explicit `--apply` and typed confirmation. No automatic reboot.
- Public repo: never commit private keys, passwords, tokens, actual hosts, private network lists, or machine-specific state. Bundled public administrator keys are explicit opt-in only, never generic defaults. Never expose Samba passwords in argv/logs.
- Preserve existing SSH access until the final phase; validate sshd effective config and handle socket activation; verify actual listener after reboot. Backup before changing files; no blanket firewall reset; fail closed on unknown firewall policy. Do not disable AppArmor or security maintenance capability.
- Bootstrap is not a parallel fleet manager. Hand ongoing SSH, firewall, Samba and inventory management to SysApps. No server runtime configuration in Git.
- Tests must not mutate the host. Syntax and unit tests before first real run; document VNC/console integration and reboot verification separately.
