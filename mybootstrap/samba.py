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
import stat
import subprocess
import time
from pathlib import Path
from typing import Dict, List, Optional, Set, Tuple

from .common import (
    apt_install,
    atomic_write,
    backup_file,
    command_exists,
    interface_addresses,
    ipv4_networks,
    prompt_bool,
    run,
    service_active,
    service_exists,
    ubuntu_major,
)
from .runtime_log import progress


SMB_CONF = Path("/etc/samba/smb.conf")
SAMBA_USER = "dvestezar"
SMB_ACCESS_CONF = SMB_CONF.parent / "smb.conf.d" / "000_init_dvestezar_access.conf"
VPN_READY_HELPER = Path("/usr/local/lib/mybootstrap/vpn_ready.py")
APPARMOR_SMBD_PROFILE = Path("/etc/apparmor.d/usr.sbin.smbd")
APPARMOR_SMBD_LOCAL = Path("/etc/apparmor.d/local/usr.sbin.smbd")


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


def render_config(fqdn: str, vpn_address: str, vpn_network: str) -> str:
    """Render the complete standalone Samba configuration used by bootstrap.

    Args:
        fqdn: Server FQDN used in the descriptive server string.
        vpn_address: Verified local VPN IPv4 address with prefix length.
        vpn_network: Verified IPv4 VPN network in CIDR form.

    Returns:
        Complete ``smb.conf`` text.
    """
    address = ipaddress.IPv4Interface(vpn_address)
    network = ipaddress.IPv4Network(vpn_network)
    if address.network != network or address.ip in (network.network_address, network.broadcast_address):
        raise RuntimeError("Samba requires a VPN host address with a non-boundary subnet prefix")
    # Samba's interface enumeration skips non-broadcast POINTOPOINT devices.
    # An explicit host/prefix selects its synthetic interface definition instead.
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

   interfaces = 127.0.0.1/8 {vpn_address}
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
        vpn_address=str(address),
        vpn_network=vpn_network,
        netbios=netbios,
        user=SAMBA_USER,
    )


def render_config_files(
    fqdn: str,
    vpn_address: str,
    vpn_network: str,
    major: int,
) -> Dict[Path, str]:
    """Render the owned Samba files using an explicit include on Ubuntu 20+.

    Args:
        fqdn: Server FQDN.
        vpn_address: Verified local VPN IPv4 address with prefix length.
        vpn_network: Verified IPv4 network in CIDR notation.
        major: Ubuntu major version; Ubuntu 18 retains the monolithic layout.

    Returns:
        Mapping of configuration paths to complete file contents. Write the
        included root-share file before the main file that references it.
    """
    full = render_config(fqdn, vpn_address, vpn_network)
    if major < 20:
        return {SMB_CONF: full}
    global_text, marker, share_text = full.partition("\n[root]\n")
    if not marker:
        raise RuntimeError("Missing root share in rendered Samba configuration")
    return {
        SMB_ACCESS_CONF: "# Managed by mybootstrap: VPN-only administrator share.\n[root]\n" + share_text,
        SMB_CONF: global_text.rstrip() + "\n\n   include = {}\n".format(SMB_ACCESS_CONF),
    }


def _allow_split_config_apparmor(
    backup_dir: Path,
    profile: Path = APPARMOR_SMBD_PROFILE,
    local: Path = APPARMOR_SMBD_LOCAL,
) -> None:
    """Allow smbd to read only our split configuration through its local policy.

    Keep the packaged profile and generated share rules untouched. Never
    switch to complain mode or grant a wildcard filesystem permission.

    Args:
        backup_dir: Directory for backing up an existing local policy.
        profile: Installed Samba AppArmor profile.
        local: Site-specific include referenced by the installed profile.

    Raises:
        RuntimeError: If the policy cannot be safely extended or reloaded.
    """
    if not command_exists("apparmor_parser"):
        raise RuntimeError("AppArmor parser unavailable for split Samba configuration")
    if profile.is_symlink() or not profile.is_file():
        raise RuntimeError("Expected Samba AppArmor profile missing or unsafe: {}".format(profile))
    if local.is_symlink() or local.parent.is_symlink() or (local.exists() and not local.is_file()):
        raise RuntimeError("Unsafe Samba AppArmor local include: {}".format(local))
    profile_text = profile.read_text(encoding="utf-8")
    if not re.search(
        r"(?m)^\s*#?\s*include\s+(?:if\s+exists\s+)?<local/usr\.sbin\.smbd>\s*(?:#.*)?$",
        profile_text,
    ):
        raise RuntimeError("Installed Samba AppArmor profile lacks the expected local include")
    existed = local.exists()
    previous = local.read_text(encoding="utf-8") if existed else ""
    mode = stat.S_IMODE(local.stat().st_mode) if existed else 0o644
    rule = "{} r,".format(SMB_ACCESS_CONF)
    updated = previous
    if not any(line.strip() == rule for line in previous.splitlines()):
        updated = previous.rstrip() + "\n\n# mybootstrap: read the managed Samba share configuration.\n" + rule + "\n"
        backup_file(local, backup_dir)
        atomic_write(local, updated, mode=mode)
    try:
        # Force parsing the current on-disk rules rather than a cached policy.
        run(["apparmor_parser", "-r", "-T", str(profile)], timeout=30)
    except Exception:
        if updated != previous:
            if existed:
                atomic_write(local, previous, mode=mode)
            else:
                local.unlink()
        raise
    progress("[Samba] AppArmor local read rule verified and profile reloaded.")


def _samba_failure_details() -> str:
    """Collect bounded service diagnostics and recent smbd AppArmor denials.

    Returns:
        Diagnostic text without reading credentials or configuration contents.
    """
    sections = []  # type: List[str]
    probes = [
        ("systemctl status", ["systemctl", "status", "--no-pager", "--full", "smbd.service"]),
        ("service journal", ["journalctl", "-u", "smbd.service", "-n", "40", "--no-pager"]),
        ("Samba log", ["tail", "-n", "60", "/var/log/samba/log.smbd"]),
        ("kernel AppArmor denials", ["journalctl", "-k", "-b", "-n", "250", "--no-pager"]),
    ]
    for label, argv in probes:
        try:
            result = run(argv, check=False, timeout=10)
        except (OSError, RuntimeError, subprocess.TimeoutExpired):
            sections.append("{}: unavailable".format(label))
            continue
        output = result.stdout.strip()
        if label == "kernel AppArmor denials":
            output = "\n".join(
                line for line in output.splitlines()
                if 'apparmor="DENIED"' in line and ('profile="smbd' in line or 'comm="smbd' in line)
            )
        if output:
            sections.append("{}:\n{}".format(label, output[-5000:]))
    return "\n\n".join(sections) if sections else "No Samba diagnostics available."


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


def _select_vpn_address(interface: str, network: ipaddress.IPv4Network) -> ipaddress.IPv4Interface:
    """Select the actual local IPv4 host/prefix on the verified VPN device.

    Args:
        interface: Kernel interface name.
        network: Previously verified VPN network.

    Returns:
        The unique host address and its original prefix.

    Raises:
        RuntimeError: If there is no unique usable host/prefix.
    """
    candidates = set()  # type: Set[ipaddress.IPv4Interface]
    for name, address, prefix in interface_addresses(interface):
        if name != interface or ":" in address:
            continue
        item = ipaddress.IPv4Interface("{}/{}".format(address, prefix))
        if item.network == network:
            candidates.add(item)
    if len(candidates) != 1:
        raise RuntimeError("Cannot select one local VPN IPv4 address on {}".format(interface))
    selected = next(iter(candidates))
    if selected.ip in (network.network_address, network.broadcast_address):
        raise RuntimeError("Samba explicit host/prefix cannot represent this VPN subnet boundary")
    return selected


def _samba_listeners() -> List[Tuple[str, int]]:
    """Read current TCP 445 listener addresses from ss.

    Returns:
        List of (address, port) tuples for local TCP 445 sockets.

    Raises:
        RuntimeError: If ss fails; a failed probe is not an empty listener set.
    """
    process = run(["ss", "-H", "-ltnp"], timeout=5)
    result = []  # type: List[Tuple[str, int]]
    for raw in process.stdout.splitlines():
        fields = raw.split()
        if len(fields) < 4:
            continue
        endpoint = fields[3]
        if not endpoint.endswith(":445"):
            continue
        host = endpoint.rsplit(":", 1)[0].strip("[]")
        result.append((host, 445))
    return result


def samba_listener_problem(listeners: Set[str], vpn_address: str) -> Optional[str]:
    """Evaluate the same strict TCP/445 binding invariant at apply and postcheck.

    Args:
        listeners: All observed local TCP/445 listener addresses.
        vpn_address: Expected local VPN IPv4 address, without prefix.

    Returns:
        Explanation of any missing or unsafe listener, otherwise None.
    """
    allowed = {"127.0.0.1", "::1", vpn_address}
    unsafe = listeners - allowed
    if unsafe:
        return "Unsafe TCP/445 listener(s): {}".format(", ".join(sorted(unsafe)))
    if vpn_address not in listeners:
        return "No TCP/445 listener on expected VPN address {}".format(vpn_address)
    return None


def _verify_samba_listeners(interface: str, address: ipaddress.IPv4Interface) -> None:
    """Wait briefly for exactly the expected VPN binding; reject unsafe binds immediately.

    Args:
        interface: Verified VPN interface name.
        address: Exact local IPv4 host/prefix configured in smb.conf.

    Raises:
        RuntimeError: If binding is missing, unexpected, or the VPN address changed.
    """
    expected = str(address.ip)
    deadline = time.monotonic() + 10.0
    while True:
        observed = set(host for host, _ in _samba_listeners())
        problem = samba_listener_problem(observed, expected)
        if observed - {"127.0.0.1", "::1", expected}:
            raise RuntimeError("{}; observed: {}".format(problem, ", ".join(sorted(observed))))
        current = {"{}/{}".format(ip, prefix) for name, ip, prefix in interface_addresses(interface)
                   if name == interface}
        if str(address) not in current:
            raise RuntimeError("VPN address changed while verifying Samba binding")
        if problem is None:
            progress("[Samba] TCP/445 listeners verified: {}".format(", ".join(sorted(observed))))
            return
        if not service_active("smbd.service") or time.monotonic() >= deadline:
            raise RuntimeError("{}; observed: {}".format(problem, ", ".join(sorted(observed)) or "none"))
        time.sleep(0.5)


def _verify_root_share(password: str, vpn_address: str) -> None:
    """Authenticate through the actual VPN-bound address and list the root share.

    The test proves the Samba identity mapping and also exercises AppArmor share
    rules.  The password is placed only in a temporary 0600 auth file under
    ``/run`` and is deleted immediately.

    Args:
        password: Samba password for ``dvestezar``.
        vpn_address: Verified local VPN IPv4 address without prefix.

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
            ["smbclient", "//{}/root".format(vpn_address), "-A", str(auth), "-m", "SMB3", "-c", "ls"],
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
    if state.get("openvpn_status") != "active_verified" or not vpn_unit or not vpn_interface or not fqdn:
        raise RuntimeError("VPN-bound Samba requires a verified OpenVPN profile in this run")

    if not prompt_bool(
        "Enable root-equivalent Samba [root] share for dvestezar on VPN only?",
        default=True,
    ):
        raise RuntimeError("Samba is required by this bootstrap profile; operator declined it")

    if not re.fullmatch(r"[A-Za-z0-9_.-]{1,15}", vpn_interface):
        raise RuntimeError("Unsafe VPN interface name for Samba/systemd configuration")
    progress("[Samba] Ensuring packages without starting the vendor default listener...")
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
    progress("[Samba] Configuring local account and Samba password for dvestezar...")
    _ensure_unix_user(SAMBA_USER)
    _set_samba_password(SAMBA_USER, password)
    progress("[Samba] Samba principal configured.")

    network = _select_vpn_network(vpn_interface)
    address = _select_vpn_address(vpn_interface, network)
    progress("[Samba] Binding to verified local VPN address {} on {}.".format(address, vpn_interface))
    files = render_config_files(fqdn, str(address), str(network), ubuntu_major())
    for path in files:
        if path.is_symlink() or path.parent.is_symlink():
            raise RuntimeError("Refusing symlink Samba configuration path: {}".format(path))
        backup_file(path, backup_dir)
    for path, content in files.items():
        atomic_write(path, content, mode=0o644)
        progress("[Samba] Configuration written: {}".format(path))
    effective = run(["testparm", "-s", str(SMB_CONF)]).stdout
    if "[root]" not in effective:
        raise RuntimeError("Samba effective configuration does not contain [root]")
    progress("[Samba] testparm: OK; root share included.")
    if SMB_ACCESS_CONF in files:
        _allow_split_config_apparmor(backup_dir)

    backup_file(VPN_READY_HELPER, backup_dir)
    atomic_write(
        VPN_READY_HELPER,
        Path(__file__).with_name("vpn_ready.py").read_text(encoding="utf-8"),
        mode=0o644,
    )

    dropin = Path("/etc/systemd/system/smbd.service.d/20-mybootstrap-vpn.conf")
    backup_file(dropin, backup_dir)
    atomic_write(
        dropin,
        (
            "[Unit]\nBindsTo={}\nPartOf={}\nAfter={}\n\n"
            "[Service]\nTimeoutStartSec=150s\n"
            "ExecStartPre=/usr/bin/python3 {} {} {}\n"
        ).format(vpn_unit, vpn_unit, vpn_unit, VPN_READY_HELPER, vpn_interface, address),
        mode=0o644,
    )
    run(["systemctl", "daemon-reload"])
    if service_exists("nmbd.service"):
        run(["systemctl", "disable", "--now", "nmbd.service"], check=False)
    progress("[Samba] Starting smbd with VPN readiness guard...")
    started = run(["systemctl", "enable", "--now", "smbd.service"], check=False)
    if started.returncode != 0:
        raise RuntimeError(
            "Samba service failed to start ({}).\n{}\n\n{}".format(
                started.returncode, started.stderr.strip(), _samba_failure_details()
            )
        )
    try:
        progress("[Samba] Checking TCP/445 listener addresses...")
        _verify_samba_listeners(vpn_interface, address)
        progress("[Samba] Testing dvestezar authentication on VPN address {}...".format(address.ip))
        _verify_root_share(password, str(address.ip))
    except Exception as exc:
        # Keep a root-equivalent share stopped and disabled when verification fails.
        run(["systemctl", "disable", "--now", "smbd.service"], check=False)
        raise RuntimeError(
            "Samba verification failed; stop/disable requested.\n{}\n\n{}".format(
                exc, _samba_failure_details()
            )
        )

    state["samba_config_files"] = [str(path) for path in files]
    state["samba_user"] = SAMBA_USER
    state["samba_root_share"] = True
    state["samba_vpn_interface"] = vpn_interface
    state["samba_vpn_network"] = str(network)
    state["samba_vpn_address"] = str(address)
    progress("[Samba] Root share verified on VPN {} ({}) only.".format(vpn_interface, network))
    return state
