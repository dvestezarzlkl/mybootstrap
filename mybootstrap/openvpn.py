"""OpenVPN client installation and one-file profile import for mybootstrap.

Profiles are supplied interactively from the local/VNC console as plaintext or
base64.  The imported profile is treated as a secret because it contains the
client private key, is never logged, and is stored root-only (0600).
"""

import base64
import binascii
import os
import re
import sys
import time
from pathlib import Path
from typing import Dict, List, Optional, Set, Tuple

from .common import (
    apt_install,
    atomic_write,
    interface_addresses,
    prompt_bool,
    run,
    service_active,
    unit_file_exists,
    validate_profile_name,
)


DANGEROUS_DIRECTIVES = (
    "up",
    "down",
    "route-up",
    "route-pre-down",
    "ipchange",
    "client-connect",
    "client-disconnect",
    "learn-address",
    "plugin",
)
FILE_DIRECTIVES = (
    "ca",
    "cert",
    "key",
    "pkcs12",
    "tls-auth",
    "tls-crypt",
    "tls-crypt-v2",
    "crl-verify",
)


def _directive_lines(text: str) -> List[List[str]]:
    """Return tokenized non-comment OpenVPN directives outside inline blocks.

    Args:
        text: Complete OpenVPN profile text.

    Returns:
        List of whitespace-tokenized directives.
    """
    result = []  # type: List[List[str]]
    in_inline = False
    for raw in text.splitlines():
        line = raw.strip()
        if line.startswith("<") and line.endswith(">"):
            if line.startswith("</"):
                in_inline = False
            else:
                in_inline = True
            continue
        if in_inline or not line or line.startswith("#") or line.startswith(";"):
            continue
        result.append(line.split())
    return result


def _inline_tags(text: str) -> Set[str]:
    """Return names of inline OpenVPN data blocks present in the profile.

    Args:
        text: Complete OpenVPN profile text.

    Returns:
        Lowercase inline block names.
    """
    return set(match.lower() for match in re.findall(r"(?m)^<([A-Za-z0-9_-]+)>\s*$", text))


def validate_onefile(text: str) -> List[str]:
    """Validate that an OpenVPN profile is self-contained enough for bootstrap.

    Executable hook directives are returned for explicit operator approval;
    unresolved certificate/key file references are rejected because a pasted
    one-file profile must not depend on unknown filesystem state.

    Args:
        text: Complete decoded OpenVPN client profile.

    Returns:
        Executable hook directives requiring explicit approval.

    Raises:
        ValueError: If the input is invalid, oversized, not a client profile,
        or references unsupported external secret/certificate files.
    """
    if not text.strip() or "\x00" in text or len(text.encode("utf-8")) > 1024 * 1024:
        raise ValueError("Invalid or oversized OpenVPN profile")
    directives = _directive_lines(text)
    names = [parts[0].lower() for parts in directives if parts]
    if "remote" not in names:
        raise ValueError("OpenVPN profile has no remote directive")
    if "client" not in names and "tls-client" not in names:
        raise ValueError("OpenVPN profile is not a client profile")

    inline = _inline_tags(text)
    for parts in directives:
        name = parts[0].lower()
        if name in FILE_DIRECTIVES and len(parts) > 1 and name not in inline:
            raise ValueError("Profile references external file for {}".format(name))
        if name == "auth-user-pass" and "auth-user-pass" not in inline:
            raise ValueError("Interactive/external auth-user-pass is not supported by bootstrap")
    return [parts[0].lower() for parts in directives if parts[0].lower() in DANGEROUS_DIRECTIVES]


def _read_hidden_lines_until(marker: str) -> str:
    """Read pasted terminal text with echo disabled until a marker line appears.

    Args:
        marker: Exact line that terminates the pasted content.

    Returns:
        Pasted content joined with Unix newlines.
    """
    old_attributes = None  # type: Optional[List[object]]
    termios_module = None
    if sys.stdin.isatty():
        import termios

        termios_module = termios
        old_attributes = termios.tcgetattr(sys.stdin.fileno())
        hidden = termios.tcgetattr(sys.stdin.fileno())
        hidden[3] = hidden[3] & ~termios.ECHO
        termios.tcsetattr(sys.stdin.fileno(), termios.TCSADRAIN, hidden)
    lines = []  # type: List[str]
    try:
        while True:
            raw = sys.stdin.readline()
            if raw == "":
                break
            line = raw.rstrip("\r\n")
            if line == marker:
                break
            lines.append(line)
    finally:
        if old_attributes is not None and termios_module is not None:
            termios_module.tcsetattr(
                sys.stdin.fileno(),
                termios_module.TCSADRAIN,
                old_attributes,
            )
            print()
    return "\n".join(lines).strip() + "\n"


def read_profile_from_console() -> str:
    """Read a plaintext or base64 one-file OpenVPN profile from the console.

    Returns:
        Decoded UTF-8 OpenVPN profile text.

    Raises:
        ValueError: If the selected format or base64/UTF-8 input is invalid.
    """
    mode = input("OpenVPN input format [plaintext/base64] (plaintext): ").strip().lower() or "plaintext"
    if mode not in ("plaintext", "base64"):
        raise ValueError("Unknown OpenVPN input format")
    print("Paste the complete profile with Shift+Insert; terminal echo is disabled.")
    print("Finish with END-OVPN on a separate line.")
    raw = _read_hidden_lines_until("END-OVPN")
    if mode == "plaintext":
        return raw
    compact = "".join(raw.split())
    try:
        decoded = base64.b64decode(compact.encode("ascii"), validate=True)
        return decoded.decode("utf-8")
    except (ValueError, UnicodeDecodeError, binascii.Error):
        raise ValueError("Invalid base64/UTF-8 OpenVPN profile")


def _layout() -> Tuple[Path, str]:
    """Detect the installed OpenVPN systemd client layout.

    Returns:
        Tuple of configuration directory and systemd instance template.

    Raises:
        RuntimeError: If neither modern nor legacy OpenVPN template is loaded.
    """
    if unit_file_exists("openvpn-client@.service"):
        return Path("/etc/openvpn/client"), "openvpn-client@{}.service"
    if unit_file_exists("openvpn@.service"):
        return Path("/etc/openvpn"), "openvpn@{}.service"
    raise RuntimeError("No supported OpenVPN systemd client template found")


def _candidate_vpn_interfaces(before: Set[str]) -> Set[str]:
    """Find tunnel-like interfaces created after starting the selected profile.

    Args:
        before: Interface names present before OpenVPN start.

    Returns:
        New tunnel/tap/OpenVPN-like interface names.
    """
    current = set(name for name, _, _ in interface_addresses())
    return set(
        name
        for name in current - before
        if name.startswith(("tun", "tap", "ovpn"))
    )


def _profile_dev(text: str) -> Optional[str]:
    """Extract a concrete ``dev`` interface name from an OpenVPN profile.

    Args:
        text: OpenVPN profile text.

    Returns:
        Concrete interface name, or ``None`` for generic ``tun``/``tap``/absent.
    """
    for parts in _directive_lines(text):
        if parts[0].lower() != "dev" or len(parts) < 2:
            continue
        value = parts[1]
        if value not in ("tun", "tap"):
            return value
    return None


def configure_openvpn(state: Dict[str, object]) -> Dict[str, object]:
    """Install OpenVPN, import/select a one-file profile, and verify it starts.

    Args:
        state: Mutable non-secret bootstrap state.

    Returns:
        Updated state containing profile, systemd unit, and detected interface.

    Raises:
        RuntimeError: If the service fails or an unambiguous VPN interface cannot
        be determined after start.
    """
    apt_install(["openvpn"], prevent_service_start=True)
    run(["systemctl", "daemon-reload"])
    profile = validate_profile_name(input("OpenVPN profile name: ").strip())
    config_dir, unit_template = _layout()
    config_dir.mkdir(parents=True, exist_ok=True)
    config_path = config_dir / (profile + ".conf")

    text = ""
    if config_path.exists():
        print("Existing OpenVPN profile found: {}".format(config_path))
        if prompt_bool("Keep and use this profile?", default=True):
            text = config_path.read_text(encoding="utf-8")
        else:
            if not prompt_bool("Replace it from console input?", default=False):
                raise RuntimeError("OpenVPN profile replacement cancelled")
            text = read_profile_from_console()
    else:
        text = read_profile_from_console()

    hooks = validate_onefile(text)
    if hooks:
        print("Profile contains executable OpenVPN hooks:")
        for hook in hooks:
            print("  {}".format(hook))
        if not prompt_bool("Allow these profile hooks?", default=False):
            raise RuntimeError("OpenVPN hooks rejected")

    if not config_path.exists() or config_path.read_text(encoding="utf-8") != text:
        atomic_write(config_path, text, mode=0o600)
    else:
        os.chmod(str(config_path), 0o600)

    unit = unit_template.format(profile)
    before = set(name for name, _, _ in interface_addresses())
    run(["systemctl", "daemon-reload"])
    run(["systemctl", "enable", "--now", unit])

    deadline = time.time() + 30.0
    candidates = set()  # type: Set[str]
    concrete_dev = _profile_dev(text)
    while time.time() < deadline:
        if service_active(unit):
            candidates = _candidate_vpn_interfaces(before)
            if concrete_dev and any(name == concrete_dev for name, _, _ in interface_addresses()):
                candidates.add(concrete_dev)
            if candidates:
                break
        time.sleep(1.0)
    if not service_active(unit):
        status = run(["systemctl", "status", "--no-pager", unit], check=False).stdout[-5000:]
        raise RuntimeError("OpenVPN service failed to start:\n{}".format(status))

    if len(candidates) != 1:
        available = sorted(
            set(name for name, _, _ in interface_addresses() if name.startswith(("tun", "tap", "ovpn")))
        )
        if len(available) == 1:
            candidates = set(available)
        else:
            print("VPN-like interfaces: {}".format(", ".join(available) if available else "none"))
            selected = input("VPN interface for this profile: ").strip()
            if selected not in available:
                raise RuntimeError("Cannot determine a verified OpenVPN interface")
            candidates = set([selected])

    interface = sorted(candidates)[0]
    state["openvpn_profile"] = profile
    state["openvpn_unit"] = unit
    state["openvpn_config"] = str(config_path)
    state["openvpn_interface"] = interface
    print("OpenVPN active: {} on {}".format(unit, interface))
    return state
