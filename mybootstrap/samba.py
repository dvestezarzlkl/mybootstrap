"""VPN-bound Samba administrator share provisioning for mybootstrap.

The Samba account ``dvestezar`` is intentionally separate from SSH.  It has a
locked Unix password and nologin shell, while Samba maps the explicitly enabled
``[root]`` share to Unix root via ``force user/group = root``.  This is therefore
root-equivalent remote filesystem access and is allowed only on a verified VPN
interface/network with an additional UFW restriction applied later.
"""

import ipaddress
import os
import pwd
import re
from pathlib import Path
from typing import Dict, List, Set, Tuple

from .common import (
    apt_install,
    atomic_write,
    backup_file,
    interface_addresses,
    ipv4_networks,
    prompt_bool,
    run,
    service_exists,
)


SMB_CONF = Path("/etc/samba/smb.conf")
SAMBA_USER = "dvestezar"


def _ensure_unix_user(username: str) -> None:
    """Ensure the Samba-only Unix identity exists, is locked, and has nologin.

    Args:
        username: Unix/Samba username to provision.

    Raises:
        RuntimeError: If an existing account unexpectedly has UID 0.
    """
    try:
        info = pwd.getpwnam(username)
        if info.pw_uid == 0:
            raise RuntimeError("Refusing Samba account with UID 0")
    except KeyError:
        run(["useradd", "--no-create-home", "--shell", "/usr/sbin/nologin", username])
    run(["usermod", "--shell", "/usr/sbin/nologin", username])
    run(["passwd", "-l", username], check=False)


def _samba_principals() -> Set[str]:
    """Return local Samba passdb principal names.

    Returns:
        Set of usernames parsed from ``pdbedit -L``.
    """
    process = run(["pdbedit", "-L"], check=False)
    principals = set()  # type: Set[str]
    for raw in process.stdout.splitlines():
        if ":" in raw:
            principals.add(raw.split(":", 1)[0])
    return principals


def _set_samba_password(username: str, password: str) -> None:
    """Create/update one Samba password without exposing it through argv/logs.

    Args:
        username: Samba principal to update.
        password: Plain secret retained only in process memory/stdin.
    """
    payload = password + "\n" + password + "\n"
    run(["smbpasswd", "-s", "-a", username], input_text=payload)
    run(["smbpasswd", "-e", username])


def render_config(fqdn: str, vpn_interface: str, vpn_network: str) -> str:
    """Render the complete standalone Samba configuration used by bootstrap.

    Args:
        fqdn: Server FQDN used in the descriptive server string.
        vpn_interface: Verified OpenVPN interface name.
        vpn_network: Verified IPv4 VPN network in CIDR form.

    Returns:
        Complete ``smb.conf`` text.
    """
    netbios = fqdn.split(".", 1)[0][:15].upper()
    return """# Managed by mybootstrap. Ongoing management belongs to SysApps.
[global]
   workgroup = WORKGROUP
   server string = %h admin server ({fqdn})
   server role = standalone server
   security = user
   passdb backend = tdbsam
   map to guest = Never

   disable netbios = yes
   smb ports = 445
   dns proxy = no
   server min protocol = SMB2_02
   server signing = mandatory

   interfaces = lo {vpn_interface} {vpn_network}
   bind interfaces only = yes
   hosts allow = 127.0.0.0/8 ::1 {vpn_network}
   hosts deny = ALL

   unix password sync = no
   pam password change = no
   usershare max shares = 0

   log file = /var/log/samba/log.%m
   max log size = 1000
   logging = file
   log level = 0
   netbios name = {netbios}

[root]
   comment = Root filesystem administrative share
   path = /
   browseable = yes
   read only = no
   guest ok = no
   valid users = {user}
   force user = root
   force group = root
   create mask = 0640
   directory mask = 0750
""".format(
        fqdn=fqdn,
        vpn_interface=vpn_interface,
        vpn_network=vpn_network,
        netbios=netbios,
        user=SAMBA_USER,
    )


def _select_vpn_network(interface: str) -> ipaddress.IPv4Network:
    """Select the single IPv4 network carried by the verified VPN interface.

    Args:
        interface: OpenVPN interface name.

    Returns:
        Selected IPv4 network.

    Raises:
        RuntimeError: If no network exists or multiple networks are ambiguous.
    """
    networks = ipv4_networks(interface)
    unique = []  # type: List[ipaddress.IPv4Network]
    for network in networks:
        if network not in unique:
            unique.append(network)
    if len(unique) == 1:
        return unique[0]
    if not unique:
        raise RuntimeError("OpenVPN interface {} has no IPv4 network".format(interface))
    print("VPN IPv4 networks on {}:".format(interface))
    for network in unique:
        print("  {}".format(network))
    selected = input("VPN network for Samba: ").strip()
    try:
        parsed = ipaddress.ip_network(selected, strict=True)
    except ValueError:
        raise RuntimeError("Invalid selected VPN network")
    if not isinstance(parsed, ipaddress.IPv4Network) or parsed not in unique:
        raise RuntimeError("Selected network is not configured on the VPN interface")
    return parsed


def _samba_listeners() -> List[Tuple[str, int]]:
    """Read current TCP 445 listener addresses from ``ss``.

    Returns:
        List of ``(address, port)`` tuples for local TCP 445 sockets.
    """
    process = run(["ss", "-H", "-ltnp"], check=False)
    result = []  # type: List[Tuple[str, int]]
    for raw in process.stdout.splitlines():
        fields = raw.split()
        if len(fields) < 4:
            continue
        endpoint = fields[3]
        if not (endpoint.endswith(":445") or endpoint.endswith("]:445")):
            continue
        host = endpoint.rsplit(":", 1)[0].strip("[]")
        result.append((host, 445))
    return result


def _verify_samba_listeners(interface: str) -> None:
    """Verify Samba listens only on loopback and current VPN addresses.

    Args:
        interface: Verified VPN interface name.

    Raises:
        RuntimeError: If no listener exists or any listener is bound elsewhere.
    """
    allowed = set(["127.0.0.1", "::1"])  # type: Set[str]
    for name, address, _ in interface_addresses(interface):
        if name == interface:
            allowed.add(address)
    listeners = _samba_listeners()
    if not listeners:
        raise RuntimeError("No Samba TCP/445 listener detected after start")
    for address, _ in listeners:
        if address in ("0.0.0.0", "::", "*") or address not in allowed:
            run(["systemctl", "stop", "smbd.service"], check=False)
            raise RuntimeError(
                "Unsafe Samba TCP/445 listener {} detected; smbd was stopped".format(address)
            )


def _verify_root_share(password: str) -> None:
    """Authenticate locally to ``[root]`` and list it through SMB3.

    The test proves the Samba identity mapping and also exercises AppArmor share
    rules.  The password is placed only in a temporary 0600 auth file under
    ``/run`` and is deleted immediately.

    Args:
        password: Samba password for ``dvestezar``.

    Raises:
        RuntimeError: If smbclient cannot list the root share.
    """
    auth = Path("/run/mybootstrap-smbclient.auth")
    try:
        atomic_write(
            auth,
            "username = {}\npassword = {}\n".format(SAMBA_USER, password),
            mode=0o600,
        )
        process = run(
            ["smbclient", "//127.0.0.1/root", "-A", str(auth), "-m", "SMB3", "-c", "ls"],
            check=False,
            timeout=20,
        )
        if process.returncode != 0:
            raise RuntimeError(
                "Samba root-share access test failed (check Samba/AppArmor): {}".format(
                    process.stderr.strip() or process.stdout.strip()
                )
            )
    finally:
        if auth.exists():
            auth.unlink()


def configure_samba(
    state: Dict[str, object],
    password: str,
    backup_dir: Path,
) -> Dict[str, object]:
    """Provision the VPN-only root-equivalent Samba administrator share.

    Args:
        state: Bootstrap state containing verified OpenVPN unit/interface/FQDN.
        password: Operator-entered Samba password for ``dvestezar``.
        backup_dir: Per-run backup directory.

    Returns:
        Updated state with Samba VPN interface/network metadata for UFW/postcheck.

    Raises:
        RuntimeError: If no verified VPN is available, Samba root principal
        exists, testparm fails, listener binding is unsafe, or share auth fails.
    """
    vpn_unit = str(state.get("openvpn_unit", ""))
    vpn_interface = str(state.get("openvpn_interface", ""))
    fqdn = str(state.get("fqdn", ""))
    if not vpn_unit or not vpn_interface or not fqdn:
        raise RuntimeError("VPN-bound Samba requires a verified OpenVPN profile in this run")

    if not prompt_bool(
        "Enable root-equivalent Samba [root] share for dvestezar on VPN only?",
        default=True,
    ):
        raise RuntimeError("Samba is required by this bootstrap profile; operator declined it")

    # Prevent the package postinst from briefly exposing the vendor default SMB listener.
    run(["systemctl", "mask", "smbd.service", "nmbd.service"], check=False)
    try:
        apt_install(
            ["samba", "smbclient", "apparmor-profiles", "apparmor-utils"],
            prevent_service_start=True,
        )
    finally:
        run(["systemctl", "unmask", "smbd.service", "nmbd.service"], check=False)
    run(["systemctl", "stop", "smbd.service", "nmbd.service"], check=False)

    if "root" in _samba_principals():
        raise RuntimeError("Samba passdb contains root; remove/review it before bootstrap")
    _ensure_unix_user(SAMBA_USER)
    _set_samba_password(SAMBA_USER, password)

    network = _select_vpn_network(vpn_interface)
    backup_file(SMB_CONF, backup_dir)
    atomic_write(SMB_CONF, render_config(fqdn, vpn_interface, str(network)), mode=0o644)
    run(["testparm", "-s", str(SMB_CONF)])

    dropin = Path("/etc/systemd/system/smbd.service.d/20-mybootstrap-vpn.conf")
    backup_file(dropin, backup_dir)
    atomic_write(
        dropin,
        "[Unit]\nBindsTo={}\nPartOf={}\nAfter={}\n\n[Service]\nExecStartPre=/usr/bin/test -e /sys/class/net/{}\n".format(
            vpn_unit,
            vpn_unit,
            vpn_unit,
            vpn_interface,
        ),
        mode=0o644,
    )
    run(["systemctl", "daemon-reload"])
    if service_exists("nmbd.service"):
        run(["systemctl", "disable", "--now", "nmbd.service"], check=False)
    run(["systemctl", "enable", "--now", "smbd.service"])
    _verify_samba_listeners(vpn_interface)
    _verify_root_share(password)

    state["samba_user"] = SAMBA_USER
    state["samba_root_share"] = True
    state["samba_vpn_interface"] = vpn_interface
    state["samba_vpn_network"] = str(network)
    print("Samba [root] verified on VPN {} ({}) only.".format(vpn_interface, network))
    return state
