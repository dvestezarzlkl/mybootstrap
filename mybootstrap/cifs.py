from __future__ import print_function

import getpass
import os
import stat
from pathlib import Path

from .common import atomic_write, apt_install, backup_file, run, ubuntu_major

FSTAB = Path("/etc/fstab")
CREDENTIALS = Path("/root/.backupsmbcred")
SHARES = (("/mnt/backups_all", "all"), ("/mnt/home", "home"))


def prompt_bool_local(message, default=True):
    suffix = " [Y/n]: " if default else " [y/N]: "
    while True:
        value = input(message + suffix).strip().lower()
        if not value:
            return default
        if value in ("y", "yes"):
            return True
        if value in ("n", "no"):
            return False


LEGACY_UNIT = Path("/etc/systemd/system/mybootstrap-cifs-shutdown.service")
STOP_SCRIPT = Path("/usr/local/lib/mybootstrap/cifs_shutdown.py")


def parse_fstab(text):
    result = {}
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        fields = line.split()
        if len(fields) < 4:
            continue
        if fields[1] in dict(SHARES):
            if fields[1] in result:
                raise RuntimeError("Duplicate fstab mountpoint: {}".format(fields[1]))
            result[fields[1]] = fields[:4]
    return result


def mounted_source(target):
    for raw in Path("/proc/self/mountinfo").read_text().splitlines():
        before, sep, after = raw.partition(" - ")
        if not sep:
            continue
        left = before.split()
        right = after.split()
        if len(left) > 4 and len(right) > 1 and left[4] == target:
            if right[0] == "autofs":
                continue
            return right[0], right[1]
    return None


def credentials_valid(path):
    path = Path(path)
    if not path.exists() or path.is_symlink():
        return False
    st = path.stat()
    if st.st_uid != 0 or stat.S_IMODE(st.st_mode) != 0o600:
        return False
    values = {}
    for raw in path.read_text().splitlines():
        if "=" in raw:
            key, value = raw.split("=", 1)
            values[key] = value
    return bool(values.get("username") and values.get("password"))


def render_entry(server, share, mountpoint, vpn_unit):
    options = [
        "credentials={}".format(CREDENTIALS),
        "vers=3.0",
        "noauto",
        "nofail",
        "_netdev",
        "x-systemd.automount",
        "x-systemd.mount-timeout=30s",
    ]
    if vpn_unit:
        options.append("x-systemd.requires={}".format(vpn_unit))
    return "//{}/{} {} cifs {} 0 0".format(server, share, mountpoint, ",".join(options))


def legacy_stop_script():
    return """#!/usr/bin/env python3
import os
import subprocess
for target in (\"/mnt/backups_all\", \"/mnt/home\"):
    if subprocess.run([\"mountpoint\", \"-q\", target]).returncode != 0:
        continue
    try:
        subprocess.run([\"/usr/bin/umount\", target], check=True, timeout=15)
    except Exception:
        subprocess.run([\"/usr/bin/umount\", \"-l\", target], check=False, timeout=10)
"""


def legacy_unit(vpn_unit):
    return """[Unit]
Description=mybootstrap Ubuntu 18 CIFS shutdown guard
After=network-online.target {vpn}
Requires={vpn}

[Service]
Type=oneshot
ExecStart=/bin/true
ExecStop=/usr/bin/python3 /usr/local/lib/mybootstrap/cifs_shutdown.py
RemainAfterExit=yes
TimeoutStopSec=40s

[Install]
WantedBy=multi-user.target
""".format(vpn=vpn_unit)


def configure_backup(state, backup_dir):
    apt_install(["cifs-utils"])
    server = input("Backup SMB server IP/host [10.8.88.3]: ").strip() or "10.8.88.3"
    vpn_unit = state.get("openvpn_unit")
    if not vpn_unit:
        raise RuntimeError("Backup CIFS requires a verified OpenVPN unit in this bootstrap run")
    old = FSTAB.read_text()
    rows = parse_fstab(old)
    additions = []
    for target, share in SHARES:
        expected_source = "//{}/{}".format(server, share)
        live = mounted_source(target)
        if live and live != ("cifs", expected_source):
            raise RuntimeError("Unexpected live mount at {}: {}".format(target, live))
        if target in rows:
            row = rows[target]
            if row[0] != expected_source or row[2] != "cifs":
                raise RuntimeError("Conflicting existing fstab entry for {}".format(target))
            print("Existing backup fstab entry preserved: {}".format(target))
            continue
        additions.append(render_entry(server, share, target, vpn_unit))
    credential_refs = set()
    for target, row in rows.items():
        options = row[3].split(",")
        if any(opt.startswith(("password=", "pass=")) for opt in options):
            raise RuntimeError("Existing fstab contains inline CIFS password for {}".format(target))
        refs = [opt.split("=", 1)[1] for opt in options if opt.startswith("credentials=")]
        if len(refs) != 1:
            raise RuntimeError("Existing CIFS entry has no single credentials= file: {}".format(target))
        credentials_refs.add(refs[0])
        missing = [opt for opt in ("_netdev", "x-systemd.automount") if opt not in options]
        if missing:
            print("Existing {} entry needs manual review; missing {}".format(target, ", ".join(missing))
    for ref in credential_refs:
        if not credentials_valid(Path(ref)):
            raise RuntimeError("Existing CIFS credentials file is invalid/unsafe: {}".format(ref))
    if additions:
        if not CREDENTIALS.exists():
            user = input("Backup SMB username: ").strip()
            password = getpass.getpass("Backup SMB password: ")
            if password != getpass.getpass("Confirm backup SMB password: "):
                raise RuntimeError("Backup SMB passwords differ")
            if not user or not password or any(ch in user + password for ch in "\r\n\x00"):
                raise RuntimeError("Invalid backup credentials")
            atomic_write(CREDENTIALS, "username={}\npassword={}\n".format(user, password), mode=0o600)
        elif not credentials_valid(CREDENTIALS):
            raise RuntimeError("Existing {} is invalid or has unsafe permissions".format(CREDENTIALS))
    for target, _ in SHARES:
        p = Path(target)
        if p.is_symlink():
            raise RuntimeError("Refusing symlink mountpoint: {}".format(target))
        if not p.exists():
            p.mkdir(parents=True, mode=0o770)
        elif not p.is_dir():
            raise RuntimeError("Mountpoint is not a directory: {}".format(target))
    if additions:
        backup_file(FSTAB, backup_dir)
        new = old.rstrip("\n") + "\n# mybootstrap backup CIFS\n" + "\n".join(additions) + "\n"
        atomic_write(FSTAB, new, mode=stat.S_IMODE(FSTAB.stat().st_mode))
        run(["systemctl", "daemon-reload"])
    for target, _ in SHARES:
        unit = run(["systemd-escape", "--path", "--suffix=automount", target]).stdout.strip()
        if unit:
            run(["systemctl", "start", unit], check=False)
    if prompt_bool_local("Test backup mounts now?", default=True):
        for target, _ in SHARES:
            proc = run(["ls", "-la", target], check=False, timeout=20)
            if proc.returncode != 0:
                print("WARNING: backup mount test failed for {}: {}".format(target, proc.stderr.strip()))
            else:
                print("Backup mount test OK: {}".format(target))
    if ubuntu_major() == 18:
        old_guard = Path("/etc/systemd/system/umount-cifs.service")
        if old_guard.exists():
            print("Existing legacy CIFS shutdown guard found; preserving it: {}".format(old_guard))
        else:
            STOP_SCRIPT.parent.mkdir(parents=True, exist_ok=True)
            atomic_write(STOP_SCRIPT, legacy_stop_script(), mode=0o755)
            atomic_write(LEGACY_UNIT, legacy_unit(vpn_unit), mode=0o644)
            run(["systemd-analyze", "verify", str(LEGACY_UNIT)])
            run(["systemctl", "daemon-reload"])
            run(["systemctl", "enable", "--now", LEGACY_UNIT.name])
            print("Ubuntu 18 CIFS shutdown guard enabled.")
    state["backup_cifs"] = True
    state["backup_server"] = server
    return state
