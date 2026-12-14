"""Optional VPN-dependent CIFS backup client provisioning for mybootstrap.

The module manages only two historical backup mountpoints, preserves compatible
existing configuration, and refuses conflicting live mounts or unsafe credential
files.  Ubuntu 18 receives an extra bounded shutdown guard because old deployments
have shown CIFS disconnect delays when networking disappears before unmount.
"""

import getpass
import ipaddress
import os
import stat
from pathlib import Path
from typing import Dict, List, Optional, Tuple

from .common import (
    apt_install,
    atomic_write,
    backup_file,
    file_mode_is,
    ipv4_networks,
    route_device,
    run,
    ubuntu_major,
)


FSTAB = Path("/etc/fstab")
CREDENTIALS = Path("/root/.backupsmbcred")
SHARES = (("/mnt/backups_all", "all"), ("/mnt/home", "home"))
LEGACY_UNIT = Path("/etc/systemd/system/mybootstrap-cifs-shutdown.service")
LEGACY_SCRIPT = Path("/usr/local/lib/mybootstrap/cifs_shutdown.py")


def parse_fstab(text: str) -> Dict[str, List[str]]:
    """Parse managed mountpoints from fstab text without normalizing other lines.

    Args:
        text: Complete fstab content.

    Returns:
        Mapping of managed mountpoint to its first four fstab fields.

    Raises:
        RuntimeError: If a managed mountpoint occurs more than once.
    """
    result = {}  # type: Dict[str, List[str]]
    managed_targets = set(target for target, _ in SHARES)
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        fields = line.split()
        if len(fields) < 4 or fields[1] not in managed_targets:
            continue
        if fields[1] in result:
            raise RuntimeError("Duplicate fstab mountpoint: {}".format(fields[1]))
        result[fields[1]] = fields[:4]
    return result


def _mounted_source(target: str) -> Optional[Tuple[str, str]]:
    """Return the live filesystem type/source mounted at a managed target.

    Args:
        target: Absolute mountpoint path.

    Returns:
        ``(fstype, source)`` for a real mount, otherwise ``None``.  The automount
        pseudo-filesystem itself is ignored.
    """
    process = run(["findmnt", "-n", "-M", target, "-o", "FSTYPE,SOURCE"], check=False)
    if process.returncode != 0 or not process.stdout.strip():
        return None
    fields = process.stdout.strip().split(None, 1)
    if len(fields) != 2 or fields[0] == "autofs":
        return None
    return fields[0], fields[1]


def credentials_valid(path: Path) -> bool:
    """Validate root ownership, exact 0600 mode, and non-empty CIFS credentials.

    Args:
        path: Credentials file path.

    Returns:
        ``True`` only for a safe regular file with username and password values.
    """
    if not file_mode_is(path, 0o600, owner_uid=0):
        return False
    values = {}  # type: Dict[str, str]
    for raw in path.read_text(encoding="utf-8").splitlines():
        if "=" in raw:
            key, value = raw.split("=", 1)
            values[key] = value
    return bool(values.get("username") and values.get("password"))


def render_entry(
    server: str,
    share: str,
    mountpoint: str,
    vpn_unit: str,
) -> str:
    """Render one VPN-dependent CIFS fstab entry.

    Args:
        server: Backup server IPv4 address.
        share: Remote SMB share name.
        mountpoint: Local mountpoint.
        vpn_unit: Exact verified OpenVPN systemd unit.

    Returns:
        Complete fstab line using systemd automount and bounded mount timeout.
    """
    options = [
        "credentials={}".format(CREDENTIALS),
        "vers=3.0",
        "noauto",
        "nofail",
        "_netdev",
        "x-systemd.automount",
        "x-systemd.mount-timeout=30s",
        "x-systemd.requires={}".format(vpn_unit),
    ]
    return "//{}/{} {} cifs {} 0 0".format(server, share, mountpoint, ",".join(options))


def _verify_route(server: str, vpn_interface: str, vpn_network: str) -> str:
    """Validate the backup endpoint is IPv4, inside the VPN, and routes via it.

    Args:
        server: Operator-provided backup server address.
        vpn_interface: Verified OpenVPN interface.
        vpn_network: Verified VPN IPv4 CIDR.

    Returns:
        Normalized backup IPv4 string.

    Raises:
        RuntimeError: If any VPN containment/routing invariant fails.
    """
    try:
        address = ipaddress.IPv4Address(server)
        network = ipaddress.IPv4Network(vpn_network, strict=True)
    except ValueError:
        raise RuntimeError("Backup server and VPN network must be valid IPv4 values")
    if address not in network:
        raise RuntimeError("Backup server {} is outside VPN {}".format(address, network))
    routed = route_device(str(address))
    if routed != vpn_interface:
        raise RuntimeError(
            "Backup server {} currently routes via {}, expected {}".format(
                address,
                routed or "none",
                vpn_interface,
            )
        )
    return str(address)


def _create_credentials() -> None:
    """Create the root-only backup credentials file from hidden console prompts."""
    if CREDENTIALS.exists():
        if not credentials_valid(CREDENTIALS):
            raise RuntimeError("Existing {} is unsafe/invalid; repair manually".format(CREDENTIALS))
        print("Existing backup credentials preserved: {}".format(CREDENTIALS))
        return
    username = input("Backup SMB username: ").strip()
    password = getpass.getpass("Backup SMB password: ")
    confirmation = getpass.getpass("Confirm backup SMB password: ")
    if password != confirmation:
        raise RuntimeError("Backup SMB passwords differ")
    if not username or not password or any(char in username + password for char in "\r\n\x00"):
        raise RuntimeError("Invalid empty or multiline backup credentials")
    atomic_write(
        CREDENTIALS,
        "username={}\npassword={}\n".format(username, password),
        mode=0o600,
    )


def _ensure_mountpoint(path: Path) -> None:
    """Create an empty managed mountpoint or validate an existing one.

    Args:
        path: Mountpoint path.

    Raises:
        RuntimeError: If the path is a symlink/non-directory or an unmounted
        existing directory contains data that could be hidden by the mount.
    """
    if path.is_symlink():
        raise RuntimeError("Refusing symlink mountpoint: {}".format(path))
    if not path.exists():
        path.mkdir(parents=True, mode=0o770)
        return
    if not path.is_dir():
        raise RuntimeError("Mountpoint is not a directory: {}".format(path))
    if _mounted_source(str(path)) is None and any(path.iterdir()):
        raise RuntimeError("Unmounted mountpoint is not empty: {}".format(path))


def _automount_unit(target: str) -> str:
    """Return the systemd automount unit name for one absolute path.

    Args:
        target: Absolute mountpoint.

    Returns:
        Escaped ``.automount`` unit name.
    """
    return run(["systemd-escape", "--path", "--suffix=automount", target]).stdout.strip()


def _legacy_shutdown_script() -> str:
    """Render the Ubuntu 18 bounded CIFS shutdown helper Python source.

    Returns:
        Standalone Python source that unmounts only the two managed mountpoints.
    """
    return '''#!/usr/bin/env python3
"""Unmount mybootstrap CIFS shares before the VPN/network disappears."""
import shutil
import subprocess


def main() -> int:
    """Unmount known CIFS targets normally, with lazy detach only as fallback."""
    umount = shutil.which("umount")
    mountpoint = shutil.which("mountpoint")
    if not umount or not mountpoint:
        return 1
    for target in ("/mnt/backups_all", "/mnt/home"):
        if subprocess.run([mountpoint, "-q", target]).returncode != 0:
            continue
        try:
            subprocess.run([umount, target], check=True, timeout=15)
        except Exception:
            subprocess.run([umount, "-l", target], check=False, timeout=10)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
'''


def _legacy_shutdown_unit(vpn_unit: str) -> str:
    """Render the Ubuntu 18 systemd guard ordered to stop before the VPN.

    Args:
        vpn_unit: Exact OpenVPN service unit.

    Returns:
        Systemd unit text.
    """
    return """[Unit]
Description=mybootstrap Ubuntu 18 CIFS shutdown guard
After=network-online.target {vpn_unit}
Requires={vpn_unit}

[Service]
Type=oneshot
ExecStart=/bin/true
ExecStop=/usr/bin/python3 {script}
RemainAfterExit=yes
TimeoutStopSec=40s

[Install]
WantedBy=multi-user.target
""".format(vpn_unit=vpn_unit, script=LEGACY_SCRIPT)


def _install_ubuntu18_shutdown_guard(vpn_unit: str, backup_dir: Path) -> None:
    """Install the legacy CIFS shutdown guard only on Ubuntu 18.04.

    Args:
        vpn_unit: Exact verified OpenVPN service unit.
        backup_dir: Per-run backup directory.
    """
    old_unit = Path("/etc/systemd/system/umount-cifs.service")
    if old_unit.exists():
        print("Existing legacy CIFS shutdown helper preserved: {}".format(old_unit))
        return
    backup_file(LEGACY_UNIT, backup_dir)
    backup_file(LEGACY_SCRIPT, backup_dir)
    LEGACY_SCRIPT.parent.mkdir(parents=True, exist_ok=True)
    atomic_write(LEGACY_SCRIPT, _legacy_shutdown_script(), mode=0o755)
    atomic_write(LEGACY_UNIT, _legacy_shutdown_unit(vpn_unit), mode=0o644)
    run(["systemd-analyze", "verify", str(LEGACY_UNIT)])
    run(["systemctl", "daemon-reload"])
    run(["systemctl", "enable", "--now", LEGACY_UNIT.name])


def configure_backup(
    state: Dict[str, object],
    backup_dir: Path,
) -> Dict[str, object]:
    """Configure and optionally test the historical backup CIFS automounts.

    Args:
        state: Bootstrap state containing verified VPN unit/interface/network.
        backup_dir: Per-run backup directory.

    Returns:
        Updated state marking configured backup CIFS and endpoint.

    Raises:
        RuntimeError: On conflicting fstab/live mounts, unsafe credentials, or
        a backup route that does not traverse the selected VPN.
    """
    vpn_unit = str(state.get("openvpn_unit", ""))
    vpn_interface = str(state.get("openvpn_interface", ""))
    vpn_network = str(state.get("samba_vpn_network", ""))
    if not vpn_unit or not vpn_interface or not vpn_network:
        raise RuntimeError("Backup CIFS requires verified OpenVPN/Samba VPN metadata")

    apt_install(["cifs-utils"])
    server_raw = input("Backup SMB server IPv4 [10.8.88.3]: ").strip() or "10.8.88.3"
    server = _verify_route(server_raw, vpn_interface, vpn_network)
    old = FSTAB.read_text(encoding="utf-8")
    existing = parse_fstab(old)

    additions = []  # type: List[str]
    for target, share in SHARES:
        expected_source = "//{}/{}".format(server, share)
        live = _mounted_source(target)
        if live and live != ("cifs", expected_source):
            raise RuntimeError("Unexpected live mount at {}: {}".format(target, live))
        if target in existing:
            fields = existing[target]
            if fields[0] != expected_source or fields[2] != "cifs":
                raise RuntimeError("Conflicting existing fstab entry for {}".format(target))
            options = set(fields[3].split(","))
            required = set(["_netdev", "x-systemd.automount"])
            missing = sorted(required - options)
            if missing:
                print(
                    "WARNING: existing {} fstab entry is preserved but lacks: {}".format(
                        target,
                        ", ".join(missing),
                    )
                )
            if "x-systemd.requires={}".format(vpn_unit) not in options:
                print(
                    "WARNING: existing {} fstab entry has no explicit dependency on {}".format(
                        target,
                        vpn_unit,
                    )
                )
            credential_options = [option for option in options if option.startswith("credentials=")]
            if any(option.startswith(("password=", "pass=")) for option in options):
                raise RuntimeError("Existing fstab contains inline CIFS password for {}".format(target))
            if len(credential_options) != 1:
                raise RuntimeError("Existing fstab entry needs one credentials= file: {}".format(target))
            credential_path = Path(credential_options[0].split("=", 1)[1])
            if not credentials_valid(credential_path):
                raise RuntimeError("Existing CIFS credentials are unsafe: {}".format(credential_path))
            print("Existing compatible fstab entry preserved: {}".format(target))
        else:
            additions.append(render_entry(server, share, target, vpn_unit))
        _ensure_mountpoint(Path(target))

    if additions:
        _create_credentials()
        backup_file(FSTAB, backup_dir)
        new_text = old.rstrip("\n") + "\n\n# mybootstrap backup CIFS\n" + "\n".join(additions) + "\n"
        atomic_write(FSTAB, new_text, mode=stat.S_IMODE(FSTAB.stat().st_mode))
        run(["systemctl", "daemon-reload"])
    for target, _ in SHARES:
        unit = _automount_unit(target)
        run(["systemctl", "start", unit], check=False)

    if input("Test backup mounts now? [Y/n]: ").strip().lower() not in ("n", "no", "ne"):
        for target, share in SHARES:
            process = run(["ls", "-la", target], check=False, timeout=20)
            live = _mounted_source(target)
            expected = ("cifs", "//{}/{}".format(server, share))
            if process.returncode != 0 or live != expected:
                raise RuntimeError(
                    "Backup mount test failed for {} (live={!r}): {}".format(
                        target,
                        live,
                        process.stderr.strip(),
                    )
                )
            print("Backup mount verified: {} -> {}".format(target, expected[1]))

    if ubuntu_major() == 18:
        _install_ubuntu18_shutdown_guard(vpn_unit, backup_dir)

    state["backup_cifs"] = True
    state["backup_server"] = server
    return state
