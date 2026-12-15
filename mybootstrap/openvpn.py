"""OpenVPN client installation and one-file profile import for mybootstrap.

Profiles are supplied interactively from the local/VNC console as plaintext or
base64.  The imported profile is treated as a secret because it contains the
client private key, is never logged, and is stored root-only (0600).
"""

import base64
import binascii
import hashlib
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
    save_state,
    service_active,
    unit_file_exists,
    validate_profile_name,
)


from .runtime_log import log_event, progress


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


def _normalized_profile(text: str) -> str:
    """Normalize OpenVPN profile text for storage and stable hashing.

    Args:
        text: Decoded OpenVPN profile text.

    Returns:
        Unix-newline text with outer whitespace removed and one trailing newline.
    """
    return text.replace("\r\n", "\n").replace("\r", "\n").strip() + "\n"


def _profile_sha256(text: str) -> str:
    """Return SHA-256 of the normalized OpenVPN profile.

    Args:
        text: Decoded OpenVPN profile text.

    Returns:
        Lowercase hexadecimal SHA-256 digest.
    """
    return hashlib.sha256(_normalized_profile(text).encode("utf-8")).hexdigest()

def _profile_summary_lines(text: str) -> List[str]:
    """Build a secret-safe summary of one normalized OpenVPN profile.

    Args:
        text: Validated normalized OpenVPN profile text.

    Returns:
        Human-readable summary lines containing only non-secret metadata.
    """
    directives = _directive_lines(text)
    names = [parts[0].lower() for parts in directives if parts]
    remotes = [parts for parts in directives if parts and parts[0].lower() == "remote"]
    remote = "not found"
    if remotes:
        first_remote = remotes[0]
        remote = " ".join(first_remote[1:4]) if len(first_remote) > 1 else "invalid"
        if len(remotes) > 1:
            remote += " (+{} more)".format(len(remotes) - 1)
    inline = _inline_tags(text)
    normalized = _normalized_profile(text)
    digest = _profile_sha256(text)
    return [
        "lines: {}".format(len(normalized.rstrip("\n").splitlines())),
        "bytes: {}".format(len(normalized.encode("utf-8"))),
        "remote: {}".format(remote),
        "inline CA: {}".format("yes" if "ca" in inline else "no"),
        "inline cert: {}".format("yes" if "cert" in inline else "no"),
        "inline key: {}".format("yes" if "key" in inline else "no"),
        "first directive: {}".format(names[0] if names else "none"),
        "last directive: {}".format(names[-1] if names else "none"),
        "sha256(normalized): {}".format(digest),
    ]


def _print_profile_summary(text: str) -> None:
    """Print secret-safe profile metadata after a successful capture.

    Args:
        text: Validated normalized OpenVPN profile text.
    """
    print("Captured profile summary:")
    for line in _profile_summary_lines(text):
        print("  {}".format(line))


def _prompt_profile_action() -> str:
    """Ask whether to use, retry, or bypass the captured OpenVPN profile.

    Returns:
        One of use, retry, or bypass.
    """
    while True:
        raw = input("Profile action [Y=use / N=retry / Q=bypass] (Y): ").strip().lower() or "y"
        if raw in ("y", "yes"):
            return "use"
        if raw in ("n", "no", "r", "retry"):
            return "retry"
        if raw in ("q", "quit", "b", "bypass"):
            return "bypass"
        print("Choose Y (use), N (retry), or Q (bypass OpenVPN-dependent steps).")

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


def read_profile_from_console() -> Optional[str]:
    """Interactively capture and structurally validate one OpenVPN onefile.

    TTY/VNC input is hidden only while the clipboard paste is in progress.
    Capture ends automatically after a short idle period, then normal terminal
    echo is restored before the operator confirms the captured profile.

    Returns:
        Structurally valid decoded UTF-8 OpenVPN profile text, or None when
        the operator explicitly bypasses OpenVPN-dependent bootstrap steps.

    Raises:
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
            _print_profile_summary(text)
        except ValueError as exc:
            print("Captured profile rejected: {}".format(exc))
            if prompt_bool("Paste the profile again?", default=True):
                continue
            return None
        action = _prompt_profile_action()
        if action == "use":
            return text
        if action == "bypass":
            return None

def _prompt_existing_profile_action(valid: bool) -> str:
    """Choose how to handle an existing profile not proven by current state.

    Args:
        valid: Whether the existing file passes onefile structural validation.

    Returns:
        One of adopt, reimport, or bypass.
    """
    while True:
        if valid:
            raw = input("Existing profile action [A=adopt / R=reimport / Q=bypass] (R): ").strip().lower() or "r"
            if raw in ("a", "adopt"):
                return "adopt"
        else:
            raw = input("Existing invalid profile [R=reimport / Q=bypass] (R): ").strip().lower() or "r"
        if raw in ("r", "retry", "reimport", "n", "no"):
            return "reimport"
        if raw in ("q", "quit", "b", "bypass"):
            return "bypass"
        print("Choose {}.".format("A, R, or Q" if valid else "R or Q"))


def _state_matches_profile(
    state: Dict[str, object],
    profile: str,
    config_path: Path,
    text: str,
) -> bool:
    """Check that the current config is exactly the profile owned by state.

    Args:
        state: Persisted non-secret bootstrap state.
        profile: Selected OpenVPN profile name.
        config_path: Selected OpenVPN config path.
        text: Current config text.

    Returns:
        True only when profile, path, and normalized SHA-256 all match state.
    """
    expected_hash = str(state.get("openvpn_config_sha256", ""))
    return bool(
        expected_hash
        and str(state.get("openvpn_profile", "")) == profile
        and str(state.get("openvpn_config", "")) == str(config_path)
        and expected_hash == _profile_sha256(text)
    )


def _interface_address_strings(interface: str) -> List[str]:
    """Return address/prefix strings currently assigned to one interface.

    Args:
        interface: Linux interface name.

    Returns:
        Sorted address/prefix strings for that interface.
    """
    return sorted(
        "{}/{}".format(address, prefix)
        for name, address, prefix in interface_addresses(interface)
        if name == interface
    )


def _remember_managed_profile(
    state: Dict[str, object],
    profile: str,
    unit: str,
    config_path: Path,
    text: str,
    status: str,
) -> None:
    """Persist non-secret ownership metadata for one managed OpenVPN profile.

    Args:
        state: Mutable bootstrap state.
        profile: Managed profile name.
        unit: Managed systemd instance.
        config_path: Managed configuration path.
        text: Managed profile text used only to calculate its digest.
        status: Lifecycle marker such as configured or active_verified.
    """
    state["openvpn_profile"] = profile
    state["openvpn_unit"] = unit
    state["openvpn_config"] = str(config_path)
    state["openvpn_config_sha256"] = _profile_sha256(text)
    state["openvpn_status"] = status
    state["openvpn_managed"] = True
    state.pop("openvpn_bypassed", None)
    save_state(state)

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


def _vpn_interface_snapshot() -> Dict[str, int]:
    """Return tunnel-like interface names mapped to their current ifindex.

    The ifindex lets bootstrap detect a recreated tun0/tap0 even when OpenVPN
    reuses the same interface name after a controlled restart.

    Returns:
        Mapping of tun/tap/ovpn interface name to kernel ifindex.
    """
    root = Path("/sys/class/net")
    result = {}  # type: Dict[str, int]
    if not root.is_dir():
        return result
    for path in root.iterdir():
        if not path.name.startswith(("tun", "tap", "ovpn")):
            continue
        try:
            result[path.name] = int((path / "ifindex").read_text(encoding="ascii").strip())
        except (OSError, ValueError):
            continue
    return result


def _vpn_like_interfaces() -> Set[str]:
    """Return currently present Linux tunnel-like interface names.

    Returns:
        Interface names beginning with tun, tap, or ovpn.
    """
    return set(_vpn_interface_snapshot())


def _changed_vpn_interfaces(
    before: Dict[str, int],
    after: Dict[str, int],
) -> Set[str]:
    """Find new or kernel-recreated tunnel interfaces between two snapshots.

    Args:
        before: Interface-name to ifindex mapping captured before service action.
        after: Current interface-name to ifindex mapping.

    Returns:
        Names absent before or present with a different ifindex afterward.
    """
    return set(
        name
        for name, ifindex in after.items()
        if name not in before or before[name] != ifindex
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


def _journal_vpn_interfaces(unit: str) -> Set[str]:
    """Extract tunnel-like interface names reported by one OpenVPN unit journal.

    Args:
        unit: Exact OpenVPN systemd unit name.

    Returns:
        Tunnel-like interface names mentioned in recent journal output.
    """
    process = run(
        ["journalctl", "-u", unit, "-n", "120", "--no-pager", "-o", "cat"],
        check=False,
    )
    journal_text = "\n".join(
        part for part in (process.stdout.strip(), process.stderr.strip()) if part
    )
    return set(
        match
        for match in re.findall(r"\b((?:tun|tap|ovpn)[A-Za-z0-9_.:-]*)\b", journal_text)
    )


def _determine_vpn_interface(
    unit: str,
    before: Dict[str, int],
    text: str,
    use_journal: bool = True,
) -> Optional[str]:
    """Determine the interface created or used by one OpenVPN systemd instance.

    OpenVPN chooses the interface. Bootstrap observes the kernel interface map
    and treats an ifindex change as recreation even if the name remains tun0.

    Args:
        unit: Exact OpenVPN systemd unit name.
        before: Tunnel interface snapshot captured before service action.
        text: Validated OpenVPN profile text.
        use_journal: Whether recent unit journal evidence may be consulted.

    Returns:
        Unambiguous interface name, otherwise None.
    """
    current_snapshot = _vpn_interface_snapshot()
    current = set(current_snapshot)
    changed = _changed_vpn_interfaces(before, current_snapshot)
    if len(changed) == 1:
        return sorted(changed)[0]
    concrete = _profile_dev(text)
    if concrete and concrete in current:
        return concrete
    if use_journal:
        journal = _journal_vpn_interfaces(unit) & current
        if len(journal) == 1:
            return sorted(journal)[0]
    if len(current) == 1:
        return sorted(current)[0]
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
    """Install/import one OpenVPN client and verify its managed runtime state.

    A profile already proven by state hash is never re-imported. An already
    active matching unit is never restarted. Service active state is treated
    only as process readiness; tunnel/interface/address readiness is verified
    separately because OpenVPN may spend significant time negotiating/failing
    over one address family before establishing the actual tunnel.

    Args:
        state: Mutable non-secret bootstrap state.

    Returns:
        Updated state containing managed profile, unit, digest, and interface.

    Raises:
        RuntimeError: If the service fails or the VPN tunnel cannot become ready.
    """
    progress("[OpenVPN] Ensuring package and systemd client template...")
    apt_install(["openvpn"], prevent_service_start=True)
    run(["systemctl", "daemon-reload"])

    managed_default = str(state.get("openvpn_profile", "")).strip()
    if managed_default:
        profile = validate_profile_name(managed_default)
        progress("[OpenVPN] Managed profile from state: {}".format(profile))
    else:
        while True:
            raw_profile = input("OpenVPN profile name: ").strip()
            if not raw_profile:
                print("OpenVPN profile name is required.")
                continue
            profile = validate_profile_name(raw_profile)
            break

    config_dir, unit_template = _layout()
    config_dir.mkdir(parents=True, exist_ok=True)
    config_path = config_dir / (profile + ".conf")
    unit = unit_template.format(profile)
    text = None  # type: Optional[str]
    managed_unchanged = False
    config_changed = False

    if config_path.exists():
        progress("[OpenVPN] Existing profile found: {}".format(config_path))
        existing_text = config_path.read_text(encoding="utf-8")
        try:
            validate_onefile(existing_text)
            existing_valid = True
        except ValueError as exc:
            existing_valid = False
            print("Existing profile failed structural validation: {}".format(exc))

        if existing_valid and _state_matches_profile(state, profile, config_path, existing_text):
            managed_unchanged = True
            text = existing_text
            progress("[OpenVPN] Managed profile hash matches state; import is skipped.")
        else:
            if existing_valid:
                print("WARNING: existing profile is not proven by current mybootstrap state/hash.")
                _print_profile_summary(existing_text)
            else:
                print("WARNING: existing profile is invalid and will not be adopted automatically.")
            action = _prompt_existing_profile_action(existing_valid)
            if action == "bypass":
                progress("[OpenVPN] Bypassed by operator; dependent Samba/CIFS steps will be skipped.")
                state["openvpn_bypassed"] = True
                save_state(state)
                return state
            if action == "adopt":
                text = existing_text
                config_changed = True
                progress("[OpenVPN] Existing file adopted as managed profile; one controlled restart will apply it.")
            else:
                text = read_profile_from_console()
                config_changed = text is not None
    else:
        text = read_profile_from_console()
        config_changed = text is not None

    if text is None:
        progress("[OpenVPN] Bypassed by operator; dependent Samba/CIFS steps will be skipped.")
        run(["systemctl", "disable", "--now", unit], check=False)
        run(["systemctl", "reset-failed", unit], check=False)
        state["openvpn_bypassed"] = True
        save_state(state)
        return state

    hooks = validate_onefile(text)
    if hooks:
        print("Profile contains executable OpenVPN hooks:")
        for hook in hooks:
            print("  {}".format(hook))
        if not prompt_bool("Allow these profile hooks?", default=False):
            raise RuntimeError("OpenVPN hooks rejected")

    normalized = _normalized_profile(text)
    if not config_path.exists() or config_path.read_text(encoding="utf-8") != normalized:
        atomic_write(config_path, normalized, mode=0o600)
        config_changed = True
    else:
        os.chmod(str(config_path), 0o600)
    text = normalized
    _remember_managed_profile(state, profile, unit, config_path, text, "configured")
    progress("[OpenVPN] Managed profile state saved: sha256 {}".format(_profile_sha256(text)))

    before = _vpn_interface_snapshot()
    progress(
        "[OpenVPN] Interface snapshot before service: {}".format(
            ", ".join("{}#{}".format(name, before[name]) for name in sorted(before))
            if before else "none"
        )
    )

    if managed_unchanged and service_active(unit) and not config_changed:
        progress("[OpenVPN] Unit is already active with unchanged managed config; restart skipped.")
        run(["systemctl", "enable", unit], check=False)
    else:
        run(["systemctl", "reset-failed", unit], check=False)
        progress("[OpenVPN] Enabling systemd unit {}...".format(unit))
        enabled = run(["systemctl", "enable", unit], check=False)
        if enabled.returncode != 0:
            raise RuntimeError(
                "Cannot enable OpenVPN unit {}: {}".format(unit, enabled.stderr.strip())
            )
        service_was_active = service_active(unit)
        verb = "restart" if service_was_active else "start"
        progress("[OpenVPN] {} {}...".format(verb.capitalize(), unit))
        started = run(["systemctl", verb, unit], check=False)
        if started.returncode != 0:
            details = _service_failure_details(unit)
            raise RuntimeError(
                "OpenVPN service failed to {}.\n{}\n\n{}".format(
                    verb,
                    started.stderr.strip(),
                    details,
                ).strip()
            )

    progress("[OpenVPN] Waiting for systemd active state (max 30 s)...")
    wait_started = time.time()
    deadline = wait_started + 30.0
    next_notice = wait_started + 5.0
    while time.time() < deadline and not service_active(unit):
        now = time.time()
        if now >= next_notice:
            progress("[OpenVPN] Still waiting for service... {} s".format(int(now - wait_started)))
            next_notice = now + 5.0
        time.sleep(1.0)
    if not service_active(unit):
        raise RuntimeError(
            "OpenVPN service did not remain active.\n{}".format(
                _service_failure_details(unit)
            )
        )
    progress("[OpenVPN] Service is active; waiting for actual tunnel readiness.")

    remembered = str(state.get("openvpn_interface", "")).strip()
    tunnel_started = time.time()
    tunnel_deadline = tunnel_started + 120.0
    next_tunnel_notice = tunnel_started
    interface = None  # type: Optional[str]
    addresses = []  # type: List[str]
    last_snapshot = _vpn_interface_snapshot()
    while time.time() < tunnel_deadline:
        if not service_active(unit):
            raise RuntimeError(
                "OpenVPN process stopped before tunnel became ready.\n{}".format(
                    _service_failure_details(unit)
                )
            )
        last_snapshot = _vpn_interface_snapshot()
        changed = _changed_vpn_interfaces(before, last_snapshot)
        if managed_unchanged and remembered and remembered in last_snapshot:
            candidate = remembered
        else:
            candidate = _determine_vpn_interface(unit, before, text, use_journal=False)
        if candidate:
            candidate_addresses = _interface_address_strings(candidate)
            if candidate_addresses:
                interface = candidate
                addresses = candidate_addresses
                break
        now = time.time()
        if now >= next_tunnel_notice:
            elapsed = int(now - tunnel_started)
            progress(
                "[OpenVPN] Waiting for tunnel... {} s; interfaces: {}; new/recreated: {}".format(
                    elapsed,
                    ", ".join("{}#{}".format(name, last_snapshot[name]) for name in sorted(last_snapshot))
                    if last_snapshot else "none",
                    ", ".join(sorted(changed)) if changed else "none",
                )
            )
            journal_candidate = _determine_vpn_interface(unit, before, text, use_journal=True)
            if journal_candidate:
                journal_addresses = _interface_address_strings(journal_candidate)
                if journal_addresses:
                    interface = journal_candidate
                    addresses = journal_addresses
                    break
            next_tunnel_notice = now + 5.0
        time.sleep(1.0)

    if not interface or not addresses:
        raise RuntimeError(
            "OpenVPN service is active but no verified tunnel with an address became ready "
            "within 120 seconds. Visible VPN-like interfaces: {}.\n{}".format(
                ", ".join(sorted(last_snapshot)) if last_snapshot else "none",
                _service_failure_details(unit),
            )
        )

    after = _vpn_interface_snapshot()
    changed = _changed_vpn_interfaces(before, after)
    progress(
        "[OpenVPN] Tunnel ready. Interface snapshot after service: {}; new/recreated: {}".format(
            ", ".join("{}#{}".format(name, after[name]) for name in sorted(after))
            if after else "none",
            ", ".join(sorted(changed)) if changed else "none",
        )
    )
    progress("[OpenVPN] Detected interface: {}".format(interface))
    progress("[OpenVPN] Interface {} address(es): {}".format(interface, ", ".join(addresses)))
    state["openvpn_interface"] = interface
    state["openvpn_interface_addresses"] = addresses
    _remember_managed_profile(state, profile, unit, config_path, text, "active_verified")
    progress("[OpenVPN] Verified managed runtime: {} on {}.".format(unit, interface))
    log_event("OpenVPN active_verified profile={} unit={} interface={}".format(profile, unit, interface))
    return state
