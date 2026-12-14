from __future__ import print_function

import os
import pwd
import re
from pathlib import Path

from .common import atomic_write, apt_install_no_start, backup_file, interface_addresses, network_for_interface, package_installed, prompt_bool, route_device, run, service_exists

SMB_CONF = Path("/etc/samba/smb.conf")


def ensure_samba_user(username, password):
    try:
        info = pwd.getpwnam(username)
        if info.pw_uid == 0:
            raise RuntimeError("Refusing UID 0 Samba user")
    except KeyError:
        run(["useradd", "--no-create-home", "--shell", "/usr/sbin/nologin", username])
    run(["usermod", "--shell", "/usr/sbin/nologin", username])
    run(["passwd", "-l", username], check=False)
    payload = password + "\n" + password + "\n"
    run(["smbpasswd", "-s", "-a", username], input_text=payload)
    run(["smbpasswd", "-e", username])


def root_samba_principal_exists():
    proc = run(["pdbedit", "-L"], check=False)
    return any(line.split(":", 1)[0] == "root" for line in proc.stdout.splitlines() if ":" in line)


def render_config(hostname, vpn_interface, vpn_network, username):
    return """# Managed by mybootstrap. Ongoing management belongs to SysApps.
[global]
   workgroup = WORKGROUP
   server string = %h admin server
   server role = standalone server
   security = user
   passdb backend = tdbsam
   map to guest = Never
   guest account = nobody
   usershare max shares = 0
   disable netbios = yes
   smb ports = 445
   server min protocol = SMB2_02
   client min protocol = SMB2_02
   server signing = mandatory
   unix password sync = no
   pam password change = no
   dns proxy = no
   interfaces = lo {iface} {network}
   bind interfaces only = yes
   hosts allow = 127.0.0.0/8 {network}
   hosts deny = ALL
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
   valid users = {user}
   force user = root
   force group = root
   create mask = 0640
   directory mask = 0750
""".format(iface=vpn_interface, network=vpn_network, netbios=hostname.split(".", 1)[0][:15].upper(), user=username)


def configure_samba(state, password, backup_dir, backup_probe="10.8.88.3"):
    samba_was_installed = package_installed("samba")
    if not samba_was_installed:
        run(["systemctl", "mask", "smbd.service", "nmbd.service"], check=False)
    try:
        apt_install_no_start(["samba", "smbclient"])
    finally:
        if not samba_was_installed:
            run(["systemctl", "unmask", "smbd.service", "nmbd.service"], check=False)
    run(["systemctl", "stop", "smbd.service", "nmbd.service"], check=False)
    username = "dvestezar"
    vpn_unit = state.get("openvpn_unit")
    if not vpn_unit:
        raise RuntimeError("Samba root share requires a verified OpenVPN systemd unit in this bootstrap run")
    candidates = [name for name in (state.get("openvpn_new_interfaces") or []) if name.startswith(("tun", "tap", "ovpn"))]
    routed = route_device(backup_probe)
    if routed and routed.startswith(("tun", "tap", "ovpn")) and routed not in candidates:
        candidates.append(routed)
    if len(candidates) != 1:
        raise RuntimeError("Cannot identify exactly one OpenVPN interface for Samba: {}".format(candidates))
    vpn_interface = candidates[0]
    vpn_network = network_for_interface(vpn_interface)
    if not vpn_network:
        raise RuntimeError("Cannot derive VPN IPv4 network from {}".format(vpn_interface))
    if vpn_network.version != 4:
        raise RuntimeError("Expected IPv4 VPN network for Samba")
    if vpn_network.prefixlen < 16 or vpn_network.prefixlen > 30:
        if not prompt_bool("Derived VPN network {} is unusually broad/narrow. Continue?".format(vpn_network), default=False):
            raise RuntimeError("Samba VPN network rejected")
    if root_samba_principal_exists():
        raise RuntimeError("Samba passdb already contains root. Remove/review it manually before bootstrap.")
    ensure_samba_user(username, password)
    backup_file(SMB_CONF, backup_dir)
    hostname = state.get("fqdn") or "server.local"
    atomic_write(SMB_CONF, render_config(hostname, vpn_interface, str(vpn_network), username), mode=0o644)
    run(["testparm", "-s", str(SMB_CONF)])
    dropin = Path("/etc/systemd/system/smbd.service.d/20-mybootstrap-vpn.conf")
    backup_file(dropin, backup_dir)
    atomic_write(dropin, "[Unit]\nRequires={}\nAfter={}\nPartOf={}\n".format(vpn_unit, vpn_unit, vpn_unit), mode=0o644)
    run(["systemctl", "daemon-reload"])
    if service_exists("nmbd.service"):
        run(["systemctl", "disable", "--now", "nmbd.service"], check=False)
    run(["systemctl", "enable", "--now", "smbd.service"])
    allowed = set(["127.0.0.1", "::1"])
    for name, address, _ in interface_addresses(vpn_interface):
        if name == vpn_interface:
            allowed.add(address)
    sockets = run(["ss", "-H", "-ltnp"], check=False).stdout.splitlines()
    seen_445 = False
    for raw in sockets:
        fields = raw.split()
        if len(fields) < 4:
            continue
        local = fields[3]
        if not (local.endswith(":445") or local.endswith("]:445")):
            continue
        seen_445 = True
        host = local.rsplit(":", 1)[0].strip("[]")
        if host in ("0.0.0.0", "::", "*", "0.0.0.0%0") or host not in allowed:
            run(["systemctl", "stop", "smbd.service"], check=False)
            raise RuntimeError("Unsafe Samba listener detected on {}. smbd was stopped.".format(host))
    if not seen_445:
        run(["systemctl", "stop", "smbd.service"], check=False)
        raise RuntimeError("No Samba TCP/445 listener detected after start")
    auth = Path("/run/mybootstrap-smbclient.auth")
    try:
        atomic_write(auth, "username = {}\npassword = {}\n".format(username, password), mode=0o600)
        run(["smbclient", "//127.0.0.1/root", "-A", str(auth), "-m", "SMB3", "-c", "ls"], timeout=15)
    finally:
        if auth.exists():
            auth.unlink()
    state["samba_user"] = username
    state["samba_vpn_interface"] = vpn_interface
    state["samba_vpn_network"] = str(vpn_network)
    state["samba_root_share"] = True
    print("Samba root share configured on VPN interface {} ({}) only.".format(vpn_interface, vpn_network))
    return state
