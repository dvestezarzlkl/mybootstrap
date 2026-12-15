#!/usr/bin/env python3
"""Post-reboot verifier for mybootstrap-managed server invariants."""

import socket
import sys
from pathlib import Path
from typing import Dict, List, Set, Tuple

from mybootstrap import __description__, __title__, __version__
from mybootstrap.common import (
    command_exists,
    global_addresses,
    interface_addresses,
    listen_ports,
    load_state,
    resolve_addresses,
    run,
    service_active,
)
from mybootstrap.runtime_log import configure_runtime_log, log_event


def _report(label: str, detail: str, passed: bool) -> int:
    """Print one normalized postcheck result and convert it to failure count.

    Args:
        label: Short invariant name.
        detail: Human-readable observed value.
        passed: Whether the invariant passed.

    Returns:
        ``0`` for pass, ``1`` for failure.
    """
    print("[{:<4}] {:28} {}".format("OK" if passed else "FAIL", label, detail))
    return 0 if passed else 1


def _tcp445_addresses() -> Set[str]:
    """Return local addresses currently listening on TCP/445.

    Returns:
        Set of textual bind addresses.
    """
    process = run(["ss", "-H", "-ltnp"], check=False)
    result = set()  # type: Set[str]
    for raw in process.stdout.splitlines():
        fields = raw.split()
        if len(fields) < 4:
            continue
        endpoint = fields[3]
        if endpoint.endswith(":445") or endpoint.endswith("]:445"):
            result.add(endpoint.rsplit(":", 1)[0].strip("[]"))
    return result


def _public_key_identity(line: str) -> str:
    """Return the algorithm and base64 body used to compare public SSH keys.

    Args:
        line: One authorized_keys/public-key line.

    Returns:
        Stable ``algorithm base64`` identity, or an empty string for invalid input.
    """
    fields = line.strip().split()
    if len(fields) < 2 or not fields[0].startswith(("ssh-", "ecdsa-", "sk-")):
        return ""
    return "{} {}".format(fields[0], fields[1])


def _root_key_present() -> bool:
    """Check that the exact bundled root administrator public key is authorized.

    Returns:
        ``True`` when the bundled public-key identity is present in
        ``/root/.ssh/authorized_keys``.
    """
    target = Path("/root/.ssh/authorized_keys")
    expected_file = Path(__file__).resolve().parent / "assets" / "ssh" / "root_authorized_key.pub"
    if not target.exists() or target.is_symlink() or not expected_file.exists():
        return False
    expected = _public_key_identity(expected_file.read_text(encoding="utf-8"))
    if not expected:
        return False
    for raw in target.read_text(encoding="utf-8").splitlines():
        if _public_key_identity(raw) == expected:
            return True
    return False


def _automatic_update_units_inactive() -> Tuple[bool, str]:
    """Check the automatic APT timer/service units disabled by bootstrap.

    Returns:
        Tuple of pass flag and comma-separated active offending units.
    """
    units = (
        "apt-daily.timer",
        "apt-daily.service",
        "apt-daily-upgrade.timer",
        "apt-daily-upgrade.service",
        "unattended-upgrades.service",
    )
    active = [unit for unit in units if service_active(unit)]
    return not active, ", ".join(active) if active else "inactive"


def _failed_units() -> List[str]:
    """Return systemd failed units after reboot.

    Returns:
        Non-empty failed unit lines, excluding the table header.
    """
    process = run(["systemctl", "--failed", "--no-legend", "--plain"], check=False)
    return [line.strip() for line in process.stdout.splitlines() if line.strip()]


def main() -> int:
    """Verify post-reboot network, security, service, and bootstrap invariants.

    Returns:
        Zero when all critical invariants pass, otherwise one.
    """
    log_path = configure_runtime_log("postcheck")
    print("{} {} postcheck".format(__title__, __version__))
    print(__description__)
    print("Postcheck log: {}".format(log_path))
    state = load_state()
    if not state:
        print("No /var/lib/mybootstrap/state.json found", file=sys.stderr)
        return 2

    failures = 0
    expected_fqdn = str(state.get("fqdn", ""))
    failures += _report("FQDN", socket.getfqdn(), socket.getfqdn() == expected_fqdn)

    timezone = run(["timedatectl", "show", "-p", "Timezone", "--value"], check=False).stdout.strip()
    failures += _report("Timezone", timezone or "unknown", timezone == "Europe/Prague")

    tracking = run(["chronyc", "tracking"], check=False)
    ntp_ok = tracking.returncode == 0 and "Leap status     : Normal" in tracking.stdout
    failures += _report("NTP/Chrony", "synchronized" if ntp_ok else "not synchronized", ntp_ok)

    apt_ok, apt_detail = _automatic_update_units_inactive()
    failures += _report("Automatic APT updates", apt_detail, apt_ok)

    ssh_port = int(state.get("ssh_port", 0) or 0)
    ports = listen_ports()
    failures += _report("SSH listener", str(ssh_port), ssh_port in ports)
    if ssh_port != 22:
        failures += _report("SSH port 22", "not listening" if 22 not in ports else "LISTENING", 22 not in ports)
    failures += _report("Root authorized key", "present" if _root_key_present() else "missing", _root_key_present())

    ufw = run(["ufw", "status", "verbose"], check=False).stdout
    ufw_ok = ufw.startswith("Status: active") and str(ssh_port) in ufw
    failures += _report("UFW", "active with SSH rule" if ufw_ok else "missing/incomplete", ufw_ok)

    if bool(state.get("contabo_ipv6_requested")):
        have_v6 = any(":" in address for address in global_addresses())
        failures += _report("Contabo IPv6", "present" if have_v6 else "missing", have_v6)

    vpn_unit = str(state.get("openvpn_unit", ""))
    if vpn_unit and not bool(state.get("openvpn_bypassed")):
        vpn_active = service_active(vpn_unit)
        failures += _report("OpenVPN", vpn_unit, vpn_active)
        vpn_interface = str(state.get("openvpn_interface", ""))
        if vpn_interface:
            addresses = [
                "{}/{}".format(address, prefix)
                for name, address, prefix in interface_addresses(vpn_interface)
                if name == vpn_interface
            ]
            failures += _report(
                "OpenVPN interface",
                "{} {}".format(vpn_interface, ", ".join(addresses) if addresses else "no address"),
                vpn_active and bool(addresses),
            )

    if bool(state.get("samba_root_share")):
        smbd_ok = service_active("smbd.service")
        failures += _report("smbd", "active" if smbd_ok else "inactive", smbd_ok)
        listeners = _tcp445_addresses()
        wildcard = bool(listeners & set(["0.0.0.0", "::", "*"]))
        vpn_interface = str(state.get("samba_vpn_interface", ""))
        vpn_addresses = set(
            address
            for name, address, _ in interface_addresses(vpn_interface)
            if name == vpn_interface
        )
        allowed = vpn_addresses | set(["127.0.0.1", "::1"])
        listener_ok = bool(listeners) and not wildcard and listeners.issubset(allowed)
        failures += _report("Samba TCP/445", ", ".join(sorted(listeners)) or "none", listener_ok)

    if bool(state.get("backup_cifs")):
        for target in ("/mnt/backups_all", "/mnt/home"):
            unit = run(["systemd-escape", "--path", "--suffix=automount", target]).stdout.strip()
            failures += _report("CIFS automount {}".format(target), unit, service_active(unit))

    sysapps_ok = Path("/opt/sys_apps/release.json").exists() and Path("/usr/local/bin/sys_apps").is_symlink()
    failures += _report("SysApps", "installed" if sysapps_ok else "missing", sysapps_ok)

    if command_exists("aa-status"):
        aa_ok = run(["aa-status", "--enabled"], check=False).returncode == 0
        failures += _report("AppArmor", "enabled" if aa_ok else "disabled", aa_ok)

    dns = resolve_addresses(expected_fqdn) if expected_fqdn else set()
    local = global_addresses()
    dns_ok = bool(dns & local) if local else bool(dns)
    failures += _report("DNS A/AAAA match", ", ".join(sorted(dns)) or "none", dns_ok)

    failed = _failed_units()
    failures += _report("Failed systemd units", "; ".join(failed) if failed else "none", not failed)

    summary = "PASS" if failures == 0 else "{} critical failure(s)".format(failures)
    print("\nPostcheck: {}".format(summary))
    log_event("postcheck result: {}".format(summary))
    return 0 if failures == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
