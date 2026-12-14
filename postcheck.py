#!/usr/bin/env python3
from __future__ import print_function

import os
import socket
import sys
from pathlib import Path

from mybootstrap.common import command_exists, global_addresses, list_listen_ports, load_state, run, service_active


def ok(label, value, good=True):
    print("[{}] {:24s} {}".format("OK" if good else "FAIL", label, value))
    return good


def main():
    state = load_state()
    if not state:
        print("No /var/lib/mybootstrap/state.json found", file=sys.stderr)
        return 2
    failures = 0
    expected_host = state.get("fqdn")
    current_host = socket.getfqdn()
    failures += 0 if ok("FQDN", current_host, current_host == expected_host) else 1
    ntp = run(["timedatectl", "show", "-p", "NTPSynchronized", "--value"], check=False).stdout.strip()
    failures += 0 if ok("NTP synchronized", ntp or "unknown", ntp == "yes") else 1
    ports = list_listen_ports()
    ssh_port = state.get("ssh_port")
    failures += 0 if ok("SSH listener", str(ssh_port), ssh_port in ports) else 1
    if ssh_port != 22:
        failures += 0 if ok("SSH port 22", "not listening", 22 not in ports) else 1
    ufw = run(["ufw", "status"], check=False).stdout
    failures += 0 if ok("UFW", "active" if ufw.startswith("Status: active") else "inactive", ufw.startswith("Status: active")) else 1
    if state.get("contabo_ipv6_requested"):
        have_v6 = any(":" in addr for addr in global_addresses())
        failures += 0 if ok("Contabo IPv6", "present" if have_v6 else "missing", have_v6) else 1
    vpn = state.get("openvpn_unit")
    if vpn:
        failures += 0 if ok("OpenVPN", vpn, service_active(vpn)) else 1
    if state.get("samba_root_share"):
        failures += 0 if ok("smbd", "active", service_active("smbd.service")) else 1
        wildcard = False
        found = False
        for raw in run(["ss", "-H", "-ltnp"], check=False).stdout.splitlines():
            fields = raw.split()
            if len(fields) < 4:
                continue
            local = fields[3]
            if local.endswith(":445") or local.endswith("]:445"):
                found = True
                host = local.rsplit(":", 1)[0].strip("[]")
                if host in ("0.0.0.0", "::", "*"):
                    wildcard = True
        failures += 0 if ok("Samba TCP/445", "VPN/loopback only" if found and not wildcard else "unsafe/missing", found and not wildcard) else 1
    sysapps = Path("/opt/sys_apps/release.json")
    launcher = Path("/usr/local/bin/sys_apps")
    failures += 0 if ok("SysApps", "installed", sysapps.exists() and launcher.is_symlink()) else 1
    aa_cmd = "aa-status" if command_exists("aa-status") else ("apparmor_status" if command_exists("apparmor_status") else None)
    if aa_cmd:
        aa = run([aa_cmd, "--enabled"], check=False)
        ok("AppArmor", "enabled" if aa.returncode == 0 else "not enabled", True)
    else:
        ok("AppArmor", "status utility unavailable", True)
    failed = run(["systemctl", "--failed", "--no-legend", "--plain"], check=False).stdout.strip()
    ok("Failed units", failed if failed else "none", not bool(failed))
    print("\nPost-check: {}".format("PASS" if failures == 0 else "{} critical failure(s)".format(failures)))
    return 0 if failures == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
