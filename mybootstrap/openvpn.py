from __future__ import print_function

import base64
import binascii
import os
import re
import time
import sys
from pathlib import Path

from .common import atomic_write, apt_install, interface_addresses, prompt_bool, run, service_active, service_exists, validate_profile_name

DANGEROUS_DIRECTIVES = ("up", "down", "route-up", "route-pre-down", "ipchange", "client-connect", "client-disconnect", "learn-address", "plugin")
FILE_DIRECTIVES = ("ca", "cert", "key", "pkcs12", "tls-auth", "tls-crypt", "tls-crypt-v2", "crl-verify")
INLINE_TAGS = ("ca", "cert", "key", "pkcs12", "tls-auth", "tls-crypt", "tls-crypt-v2")


def _directive_lines(text):
    result = []
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or line.startswith(";") or line.startswith("<"):
            continue
        parts = line.split()
        result.append(parts)
    return result


def validate_onefile(text):
    if "\x00" in text or len(text) > 1024 * 1024:
        raise ValueError("Invalid or oversized OpenVPN profile")
    lines = _directive_lines(text)
    names = [parts[0].lower() for parts in lines if parts]
    if "remote" not in names:
        raise ValueError("OpenVPN profile has no remote directive")
    if "client" not in names and "tls-client" not in names:
        raise ValueError("OpenVPN profile is not a client profile")
    lower = text.lower()
    for directive in FILE_DIRECTIVES:
        for parts in lines:
            if parts and parts[0].lower() == directive and len(parts) > 1:
                if "<{}>".format(directive) not in lower:
                    raise ValueError("Profile references external file for {}".format(directive))
    for parts in lines:
        if parts and parts[0].lower() == "auth-user-pass" and "<auth-user-pass>" not in lower:
            raise ValueError("Interactive/external auth-user-pass is not supported by unattended bootstrap")
    hooks = []
    for parts in lines:
        if parts and parts[0].lower() in DANGEROUS_DIRECTIVES:
            hooks.append(" ".join(parts))
    return hooks


def read_profile_from_console():
    mode = input("OpenVPN input format [plaintext/base64] (plaintext): ").strip().lower() or "plaintext"
    if mode not in ("plaintext", "base64"):
        raise ValueError("Unknown input format")
    print("Paste the complete profile. Input echo is disabled. Finish with END-OVPN on a separate line.")
    lines = []
    old_term = None
    try:
        if sys.stdin.isatty():
            import termios
            old_term = termios.tcgetattr(sys.stdin.fileno())
            no_echo = termios.tcgetattr(sys.stdin.fileno())
            no_echo[3] = no_echo[3] & ~termios.ECHO
            termios.tcsetattr(sys.stdin.fileno(), termios.TCSADRAIN, no_echo)
        while True:
            line = sys.stdin.readline()
            if line == "":
                break
            line = line.rstrip("\r\n")
            if line == "END-OVPN":
                break
            lines.append(line)
    finally:
        if old_term is not None:
            termios.tcsetattr(sys.stdin.fileno(), termios.TCSADRAIN, old_term)
            print()
    raw = "\n".join(lines).strip() + "\n"
    if mode == "base64":
        compact = "".join(raw.split())
        try:
            raw = base64.b64decode(compact.encode("ascii"), validate=True).decode("utf-8")
        except (ValueError, UnicodeDecodeError, binascii.Error):
            raise ValueError("Invalid base64/UTF-8 OpenVPN profile")
    return raw


def choose_layout():
    if service_exists("openvpn-client@.service"):
        return Path("/etc/openvpn/client"), "openvpn-client@{}.service"
    if service_exists("openvpn@.service"):
        return Path("/etc/openvpn"), "openvpn@{}.service"
    raise RuntimeError("No supported OpenVPN systemd template found after package installation")


def install_or_select_profile(state):
    apt_install(["openvpn"])
    profile = validate_profile_name(input("OpenVPN profile name: "))
    config_dir, unit_template = choose_layout()
    config_dir.mkdir(parents=True, exist_ok=True)
    config_path = config_dir / (profile + ".conf")
    if config_path.exists():
        print("Existing OpenVPN profile found: {}".format(config_path))
        if not prompt_bool("Keep and use this existing profile?", default=True):
            if not prompt_bool("Replace the existing profile from console input?", default=False):
                raise RuntimeError("OpenVPN profile replacement cancelled")
            text = read_profile_from_console()
            hooks = validate_onefile(text)
            if hooks:
                print("Profile contains executable hooks:")
                for hook in hooks:
                    print("  " + hook)
                if not prompt_bool("Allow these hooks?", default=False):
                    raise RuntimeError("OpenVPN profile hooks rejected")
            atomic_write(config_path, text, mode=0o600)
    else:
        text = read_profile_from_console()
        hooks = validate_onefile(text)
        if hooks:
            print("Profile contains executable hooks:")
            for hook in hooks:
                print("  " + hook)
            if not prompt_bool("Allow these hooks?", default=False):
                raise RuntimeError("OpenVPN profile hooks rejected")
        atomic_write(config_path, text, mode=0o600)
    os.chmod(str(config_path), 0o600)
    unit = unit_template.format(profile)
    before = set(name for name, _, _ in interface_addresses())
    run(["systemctl", "daemon-reload"])
    run(["systemctl", "enable", "--now", unit])
    deadline = time.time() + 30
    new_interfaces = set()
    while time.time() < deadline:
        if service_active(unit):
            current = set(name for name, _, _ in interface_addresses())
            new_interfaces = current - before
            if new_interfaces:
                break
        time.sleep(1)
    if not service_active(unit):
        status = run(["systemctl", "status", "--no-pager", unit], check=False).stdout[-4000:]
        raise RuntimeError("OpenVPN service did not start:\n{}".format(status))
    state["openvpn_profile"] = profile
    state["openvpn_unit"] = unit
    state["openvpn_config"] = str(config_path)
    state["openvpn_new_interfaces"] = sorted(new_interfaces)
    print("OpenVPN service active: {}".format(unit))
    if new_interfaces:
        print("New VPN interface(s): {}".format(", ".join(sorted(new_interfaces))))
    return state
