#!/usr/bin/env python3
"""Interactive console/VNC entry point for one-time Ubuntu VPS provisioning."""

import os
import socket
import sys
import traceback
from typing import Dict

from mybootstrap import __description__, __title__, __version__
from mybootstrap.cifs import configure_backup
from mybootstrap.common import (
    load_state,
    prompt_bool,
    prompt_secret,
    require_root,
    run,
    save_state,
    ssh_effective_ports,
    ubuntu_major,
    validate_fqdn,
    validate_port,
)
from mybootstrap.openvpn import configure_openvpn
from mybootstrap.runtime_log import configure_runtime_log, current_log_path, log_event, progress
from mybootstrap.samba import configure_samba
from mybootstrap.system import (
    apt_update_and_packages,
    configure_hostname,
    configure_locale_and_time,
    configure_root_shell,
    create_backup_dir,
    disable_automatic_updates,
    finalize_access,
    install_mc_assets,
    install_motd,
    install_sysapps,
    maybe_enable_contabo_ipv6,
    root_authorized_key_status,
)


def _ask_fqdn() -> str:
    """Ask until the operator supplies a valid three-label server FQDN.

    Returns:
        Validated lowercase FQDN.
    """
    current = socket.getfqdn()
    default = current if current.count(".") >= 2 else ""
    while True:
        suffix = " [{}]".format(default) if default else ""
        raw = input("Server FQDN{}: ".format(suffix)).strip() or default
        try:
            return validate_fqdn(raw)
        except (TypeError, ValueError) as exc:
            print("Invalid FQDN: {}".format(exc))


def _ask_ssh_port() -> int:
    """Ask for the final SSH port, preferring an existing non-standard port.

    Returns:
        Validated TCP port greater than 1000.
    """
    current = ssh_effective_ports()
    default = current[0] if len(current) == 1 and current[0] > 1000 else 2222
    while True:
        raw = input("SSH port [{}]: ".format(default)).strip() or str(default)
        try:
            return validate_port(raw)
        except (TypeError, ValueError) as exc:
            print("Invalid SSH port: {}".format(exc))


def _preflight_summary() -> None:
    """Print the minimal current host state needed before accepting Apply."""
    print("\nPreflight")
    print("  Ubuntu major: {}".format(ubuntu_major()))
    print("  Current FQDN: {}".format(socket.getfqdn()))
    ports = ssh_effective_ports()
    print("  Current sshd port(s): {}".format(", ".join(str(port) for port in ports) or "unknown"))
    ufw = run(["ufw", "status"], check=False).stdout.strip() if os.path.exists("/usr/sbin/ufw") else "not installed"
    print("  UFW: {}".format(ufw.splitlines()[0] if ufw else "unknown"))
    apparmor = run(["aa-status", "--enabled"], check=False).returncode == 0 if os.path.exists("/usr/sbin/aa-status") else None
    print("  AppArmor: {}".format("enabled" if apparmor else "not detected yet"))
    print("  SysApps: {}".format("present" if os.path.isdir("/opt/sys_apps") else "not installed"))
    _, key_detail = root_authorized_key_status()
    print("  Root SSH public key: {}".format(key_detail))


def _checkpoint(state: Dict[str, object], stage: str) -> None:
    """Persist a non-secret stage checkpoint for inspection/retry.

    Args:
        state: Mutable bootstrap state mapping.
        stage: Human-readable completed stage identifier.
    """
    state["last_completed_stage"] = stage
    save_state(state)
    log_event("checkpoint completed: {}".format(stage))


def main() -> int:
    """Run the complete interactive bootstrap and leave reboot as explicit choice.

    Returns:
        Process exit code: zero for a prepared pre-reboot checkpoint, non-zero
        for cancellation or failure.
    """
    require_root()
    log_path = configure_runtime_log("bootstrap")
    print("{} {}".format(__title__, __version__))
    print(__description__)
    print("Installation log: {}".format(log_path))
    log_event("starting {} {} - {}".format(__title__, __version__, __description__))
    print("SSH is not restarted until the final reboot. Keep the VNC console open.\n")
    _preflight_summary()

    # The three operator values agreed as the base bootstrap inputs.
    fqdn = _ask_fqdn()
    ssh_port = _ask_ssh_port()
    samba_password = prompt_secret("Samba password for dvestezar: ")

    use_openvpn = prompt_bool("Configure/import OpenVPN now?", default=True)
    use_backup = False
    if use_openvpn:
        use_backup = prompt_bool("Configure backup CIFS mounts?", default=False)

    print("\nPlan")
    print("  FQDN: {}".format(fqdn))
    print("  Final SSH port: {}".format(ssh_port))
    print("  Root SSH public key: verify/import in final pre-reboot stage")
    print("  Samba: dvestezar -> [root], root-equivalent, VPN-only")
    print("  OpenVPN: {}".format("yes" if use_openvpn else "no (Samba will remain unconfigured)"))
    print("  Backup CIFS: {}".format("yes" if use_backup else "no"))
    print("  AppArmor: keep enabled")
    print("  Automatic APT upgrades: disable; manual apt remains available")
    if input("\nType APPLY to continue: ").strip() != "APPLY":
        print("Cancelled without applying changes.")
        return 2

    backup_dir = create_backup_dir()
    state = load_state()
    state["fqdn"] = fqdn
    state["backup_dir"] = str(backup_dir)
    state["last_bootstrap_log"] = str(log_path)
    save_state(state)

    progress("\n==> Packages")
    apt_update_and_packages()
    _checkpoint(state, "packages")

    progress("\n==> Base system")
    disable_automatic_updates(backup_dir)
    configure_locale_and_time()
    configure_hostname(fqdn, backup_dir)
    configure_root_shell()
    state = maybe_enable_contabo_ipv6(state)
    install_mc_assets(backup_dir)
    install_motd(backup_dir)
    _checkpoint(state, "base-system")

    progress("\n==> SysApps")
    install_sysapps()
    _checkpoint(state, "sysapps")

    if use_openvpn:
        progress("\n==> OpenVPN")
        state = configure_openvpn(state)
        if state.get("openvpn_bypassed"):
            _checkpoint(state, "openvpn-bypassed")
            print(
                "WARNING: OpenVPN bypassed; VPN-bound Samba and backup CIFS are intentionally skipped."
            )
        else:
            _checkpoint(state, "openvpn")
            progress("\n==> Samba")
            state = configure_samba(state, samba_password, backup_dir)
            _checkpoint(state, "samba")
            if use_backup:
                progress("\n==> Backup CIFS")
                state = configure_backup(state, backup_dir)
                _checkpoint(state, "backup-cifs")
    else:
        print("WARNING: OpenVPN skipped, therefore VPN-bound Samba is intentionally not configured.")
    del samba_password

    progress("\n==> Final SSH/UFW access staging")
    state = finalize_access(ssh_port, state, backup_dir)
    _checkpoint(state, "pre-reboot")

    print("\nPre-reboot checkpoint complete.")
    print("  Backups: {}".format(backup_dir))
    print("  Final SSH port after reboot: {}".format(ssh_port))
    print("  Root public key installed; root password SSH disabled in staged sshd config.")
    print("  Keep VNC available until postcheck passes.")
    print("  After reboot: cd {} && python3 postcheck.py".format(os.path.dirname(os.path.abspath(__file__))))

    if prompt_bool("Reboot now?", default=True):
        os.execvp("systemctl", ["systemctl", "reboot"])
    print("Reboot manually when ready: systemctl reboot")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        print("\nCancelled by operator.")
        sys.exit(130)
    except Exception as exc:
        log_event("ERROR: {}".format(exc))
        print("\nERROR: {}".format(exc), file=sys.stderr)
        log_path = current_log_path()
        if log_path is not None:
            print("Installation log: {}".format(log_path), file=sys.stderr)
        print("VNC/local console remains the recovery path. Review backups and state before retrying.", file=sys.stderr)
        if os.environ.get("MYBOOTSTRAP_DEBUG") == "1":
            traceback.print_exc()
        sys.exit(1)
