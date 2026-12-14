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



def _inline_tag_counts(text: str) -> Dict[str, int]:
    """Count inline OpenVPN data blocks by lowercase tag name.

    Args:
        text: Complete OpenVPN profile text.

    Returns:
        Mapping of inline tag name to opening-tag count.
    """
    counts = {}  # type: Dict[str, int]
    for match in re.findall(r"(?m)^<([A-Za-z0-9_-]+)>\s*$", text):
        name = match.lower()
        counts[name] = counts.get(name, 0) + 1
    return counts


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
    if names.count("client") > 1 or names.count("tls-client") > 1:
        raise ValueError("Profile appears to have been pasted more than once")
    inline_counts = _inline_tag_counts(text)
    unique_inline = set(FILE_DIRECTIVES + ("auth-user-pass",))
    duplicate_inline = sorted(
        name for name, count in inline_counts.items() if name in unique_inline and count > 1
    )
    if duplicate_inline:
        raise ValueError(
            "Profile contains duplicate inline block(s): {}".format(
                ", ".join("<{}>".format(name) for name in duplicate_inline)
            )
        )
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


def _read_non_tty_until_marker(marker: str) -> str:
    """Read redirected profile text until an explicit marker line.

    This deterministic fallback exists for redirected stdin and automated tests.
    Interactive TTY/VNC sessions use idle-delimited hidden paste capture instead.

    Args:
        marker: Exact line that terminates redirected input.

    Returns:
        Captured text normalized to a single trailing newline.
    """
    lines = []  # type: List[str]
    while True:
        raw = sys.stdin.readline()
        if raw == "":
            break
        line = raw.rstrip("\r\n")
        if line == marker:
            break
        lines.append(line)
    return "\n".join(lines).strip() + "\n"


def _read_hidden_tty_paste(idle_timeout: float = 1.0) -> str:
    """Capture one clipboard paste from a TTY without echoing secret contents.

    The terminal is temporarily switched out of canonical mode so the complete
    clipboard can be read even when its last line has no newline. Capture ends
    automatically after idle_timeout seconds without additional bytes. Progress
    exposes only byte/line counts and never profile contents.

    Args:
        idle_timeout: Quiet interval in seconds that marks the end of one paste.

    Returns:
        Captured UTF-8 text normalized to Unix newlines and one trailing newline.

    Raises:
        ValueError: If the pasted bytes are empty or not valid UTF-8.
    """
    import select
    import termios

    file_descriptor = sys.stdin.fileno()
    old_attributes = termios.tcgetattr(file_descriptor)
    hidden = termios.tcgetattr(file_descriptor)
    hidden[3] = hidden[3] & ~(termios.ECHO | termios.ICANON)
    hidden[6][termios.VMIN] = 0
    hidden[6][termios.VTIME] = 0
    chunks = []  # type: List[bytes]
    byte_count = 0
    newline_count = 0
    last_byte_is_newline = False
    try:
        termios.tcsetattr(file_descriptor, termios.TCSADRAIN, hidden)
        print("Waiting for clipboard paste...", flush=True)
        while True:
            timeout = None if not chunks else idle_timeout
            ready, _, _ = select.select([file_descriptor], [], [], timeout)
            if not ready:
                break
            chunk = os.read(file_descriptor, 4096)
            if not chunk:
                break
            chunks.append(chunk)
            byte_count += len(chunk)
            newline_count += chunk.count(b"\n")
            last_byte_is_newline = chunk.endswith(b"\n")
            line_count = newline_count + (0 if last_byte_is_newline else 1)
            print(
                "\rReceiving OpenVPN profile: {} lines / {} bytes".format(
                    line_count,
                    byte_count,
                ),
                end="",
                flush=True,
            )
    finally:
        termios.tcsetattr(file_descriptor, termios.TCSADRAIN, old_attributes)
        print()
    raw_bytes = b"".join(chunks)
    if not raw_bytes:
        raise ValueError("No OpenVPN profile data captured")
    try:
        text = raw_bytes.decode("utf-8")
    except UnicodeDecodeError:
        raise ValueError("Pasted OpenVPN profile is not valid UTF-8")
    return text.replace("\r\n", "\n").replace("\r", "\n").strip() + "\n"


def _read_hidden_paste() -> str:
    """Read one hidden OpenVPN paste from TTY or deterministic redirected stdin.

    Returns:
        Captured profile input with one trailing newline.
    """
    if sys.stdin.isatty():
        return _read_hidden_tty_paste()
    return _read_non_tty_until_marker("END-OVPN")


def _decode_profile_input(raw: str, mode: str) -> str:
    """Decode captured plaintext or base64 console input.

    Args:
        raw: Captured console text.
        mode: Either plaintext or base64.

    Returns:
        Decoded UTF-8 OpenVPN profile.

    Raises:
        ValueError: If base64 or UTF-8 decoding fails.
    """
    if mode == "plaintext":
        return raw
    compact = "".join(raw.split())
    try:
        decoded = base64.b64decode(compact.encode("ascii"), validate=True)
        return decoded.decode("utf-8")
    except (ValueError, UnicodeDecodeError, binascii.Error):
        raise ValueError("Invalid base64/UTF-8 OpenVPN profile")


def read_profile_from_console() -> str:
    """Interactively capture and structurally validate one OpenVPN onefile.

    TTY/VNC input is hidden only while the clipboard paste is in progress.
    Capture ends automatically after a short idle period, then normal terminal
    echo is restored before the operator confirms the captured profile.

    Returns:
        Structurally valid decoded UTF-8 OpenVPN profile text.

    Raises:
        RuntimeError: If the operator rejects the profile and declines retry.
        ValueError: If the selected input format is unknown.
    """
    mode = input("OpenVPN input format [plaintext/base64] (plaintext): ").strip().lower() or "plaintext"
    if mode not in ("plaintext", "base64"):
        raise ValueError("Unknown OpenVPN input format")
    while True:
        if sys.stdin.isatty():
            print("Paste the profile ONCE with Shift+Insert. Its contents stay hidden.")
            print("Capture finishes automatically about one second after the paste stops.")
        else:
            print("Read redirected OpenVPN input until END-OVPN.")
        try:
            raw = _read_hidden_paste()
            text = _decode_profile_input(raw, mode)
            line_count = len(text.rstrip("\n").splitlines())
            byte_count = len(text.encode("utf-8"))
            print("Captured {} lines / {} bytes. Terminal echo restored.".format(line_count, byte_count))
            validate_onefile(text)
            print("OpenVPN onefile structural validation: OK")
        except ValueError as exc:
            print("Captured profile rejected: {}".format(exc))
            if prompt_bool("Paste the profile again?", default=True):
                continue
            raise RuntimeError("OpenVPN profile import cancelled")
        if prompt_bool("Use this captured OpenVPN profile?", default=True):
            return text
        if not prompt_bool("Paste the profile again?", default=True):
            raise RuntimeError("OpenVPN profile import cancelled")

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


def _service_failure_details(unit: str) -> str:
    """Collect bounded systemd diagnostics for a failed OpenVPN instance.

    Args:
        unit: Exact OpenVPN systemd unit name.

    Returns:
        Human-readable status and recent journal text. Profile contents and
        private key material are never read.
    """
    sections = []  # type: List[str]
    status = run(["systemctl", "status", "--no-pager", "--full", unit], check=False)
    status_text = "\n".join(
        part for part in (status.stdout.strip(), status.stderr.strip()) if part
    )
    if status_text:
        sections.append("systemctl status:\n{}".format(status_text[-6000:]))
    journal = run(
        ["journalctl", "-u", unit, "-n", "80", "--no-pager", "-o", "cat"],
        check=False,
    )
    journal_text = "\n".join(
        part for part in (journal.stdout.strip(), journal.stderr.strip()) if part
    )
    if journal_text:
        sections.append("recent journal:\n{}".format(journal_text[-8000:]))
    return "\n\n".join(sections) if sections else "No systemd diagnostics available."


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
    unit = unit_template.format(profile)

    text = ""
    if config_path.exists():
        print("Existing OpenVPN profile found: {}".format(config_path))
        existing_text = config_path.read_text(encoding="utf-8")
        try:
            validate_onefile(existing_text)
            existing_valid = True
        except ValueError as exc:
            existing_valid = False
            print("Existing profile failed structural validation: {}".format(exc))
        failed_before = run(["systemctl", "is-failed", "--quiet", unit], check=False).returncode == 0
        if failed_before:
            print("Previous OpenVPN start for this profile is in FAILED state.")
        keep_default = existing_valid and not failed_before
        if existing_valid and prompt_bool("Keep and retry the existing profile?", default=keep_default):
            text = existing_text
        else:
            if not prompt_bool("Replace it from console input?", default=True):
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

    before = set(name for name, _, _ in interface_addresses())
    run(["systemctl", "daemon-reload"])
    started = run(["systemctl", "enable", "--now", unit], check=False)
    if started.returncode != 0:
        details = _service_failure_details(unit)
        raise RuntimeError(
            "OpenVPN service failed to start.\n{}\n\n{}".format(
                started.stderr.strip(),
                details,
            ).strip()
        )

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
        raise RuntimeError(
            "OpenVPN service did not remain active.\n{}".format(
                _service_failure_details(unit)
            )
        )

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
