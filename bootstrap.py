#!/usr/bin/env python3
from __future__ import print_function

import os
import socket
import sys
import traceback

from mybootstrap.common import load_state, prompt_bool, prompt_secret, require_root, save_state, ssh_effective_ports, validate_fqdn, validate_port
from mybootstrap.cifs import configure_backup
from mybootstrap.openvpn import install_or_select_profile
from mybootstrap.samba import configure_samba
from mybootstrap.system import apt_update_and_packages, configure_hostname, configure_locale_time, configure_root_shell, create_backup_dir, disable_automatic_updates, final_ssh_and_firewall, install_mc_assets, install_motd, install_sysapps, maybe_enable_contabo_ipv6


def ask_fqdn():
    current = socket.getfqdn()
    default = current if current.count(".") >= 2 else ""
    while True:
        prompt = "Server FQDN{}: ".format(" [{}]".format(default) if default else "")
        raw = input(prompt).strip() or default
        try:
            return validate_fqdn(raw)
        except Exception as exc:
            print("Invalid FQDN: {}".format(exc))


def ask_port():
    ports = ssh_effective_ports()
    current = ports[0] if len(ports) == 1 and ports[0] > 1000 else None
    default = current or 2222
    while True:
        raw = input("SSH port [{}]: ".format(default)).strip() or str(default)
        try:
            return validate_port(raw)
        except Exception as exc:
            print("Invalid port: {}".format(exc))


def main():
    require_root()
    print("mybootstrap - console/VNC provisioning")
    print("No SSH restart is performed until the final reboot stage.\n")
    fqdn = ask_fqdn()
    ssh_port = ask_port()
    samba_password = prompt_secret("Samba password for dvestezar: ")
    configure_openvpn = prompt_bool("Use/configure OpenVPN on this server?", default=True)
    configure_cifs = prompt_bool("Use backup CIFS mounts on this server?", default=False)
    print("\nPlan:")
    print("  FQDN: {}".format(fqdn))
    print("  SSH port after reboot: {}".format(ssh_port))
    print("  Samba admin user: dvestezar (VPN only, root-equivalent share)")
    print("  OpenVPN: {}".format("yes" if configure_openvpn else "no"))
    print("  Backup CIFS: {}".format("yes" if configure_cifs else "no"))
    print("  AppArmor: keep enabled")
    print("  Automatic APT upgrades: disable; manual apt remains available")
    if input("\nType APPLY to continue: ").strip() != "APPLY":
        print("Cancelled without applying changes.")
        return 2

    backup_dir = create_backup_dir()
    state = load_state()
    state["fqdn"] = fqdn
    state["bootstrap_backup"] = str(backup_dir)
    save_state(state)

    apt_update_and_packages()
    disable_automatic_updates(backup_dir)
    configure_locale_time()
    configure_hostname(fqdn, backup_dir)
    configure_root_shell()
    state = maybe_enable_contabo_ipv6(state)
    install_mc_assets(backup_dir)
    install_motd(backup_dir)
    install_sysapps()
    if configure_openvpn:
        state = install_or_select_profile(state)
        save_state(state)
    state = configure_samba(state, samba_password, backup_dir)
    del samba_password
    save_state(state)
    if configure_cifs:
        state = configure_backup(state, backup_dir)
        save_state(state)
    state = final_ssh_and_firewall(ssh_port, state, backup_dir)
    save_state(state)

    print("\nBootstrap completed to pre-reboot checkpoint.")
    print("Backup directory: {}".format(backup_dir))
    print("Do not close the VNC console until post-reboot SSH/VPN/Samba checks pass.")
    print("After reboot run: cd {} && python3 postcheck.py".format(os.path.dirname(os.path.abspath(__file__))))
    if prompt_bool("Reboot now?", default=False):
        os.execvp("systemctl", ["systemctl", "reboot"])
    else:
        print("Reboot manually when ready: systemctl reboot")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        print("\nCancelled by user.")
        sys.exit(130)
    except Exception as exc:
        print("\nERROR: {}".format(exc), file=sys.stderr)
        print("The local/VNC console remains the recovery path. Review backups and state before retrying.", file=sys.stderr)
        if os.environ.get("MYBOOTSTRAP_DEBUG") == "1":
            traceback.print_exc()
        sys.exit(1)
