"""Shared, dependency-free primitives for the mybootstrap provisioning tool.

The module deliberately uses only Python 3.6 standard-library features so the
same checkout can bootstrap Ubuntu 18.04 and newer releases.  Mutating helpers
are intentionally small and explicit; higher-level policy lives in the owning
module (system, OpenVPN, Samba, or CIFS).
"""

import getpass
import ipaddress
import json
import os
import re
import shutil
import socket
import stat
import subprocess
import tempfile
from pathlib import Path
from typing import Dict, Iterable, List, Optional, Sequence, Set, Tuple


from .runtime_log import log_command_result


STATE_DIR = Path("/var/lib/mybootstrap")
STATE_FILE = STATE_DIR / "state.json"
BACKUP_ROOT = Path("/var/backups/mybootstrap")


def run(
    argv: Sequence[str],
    check: bool = True,
    input_text: Optional[str] = None,
    timeout: Optional[int] = None,
) -> subprocess.CompletedProcess:
    """Run one command without a shell and capture UTF-8 compatible text output.

    Args:
        argv: Exact command and argument vector.  Shell parsing is never used.
        check: Raise ``RuntimeError`` when the command exits non-zero.
        input_text: Optional confidential text supplied to the child on stdin;
            child output is excluded from logs and error messages in this case.
        timeout: Optional command timeout in seconds.

    Returns:
        The completed ``subprocess.CompletedProcess`` instance.

    Raises:
        RuntimeError: If ``check`` is true and the command exits non-zero.
        subprocess.TimeoutExpired: If the optional timeout is exceeded.
    """
    environment = os.environ.copy()
    environment["LC_ALL"] = "C"
    environment["LANG"] = "C"
    process = subprocess.run(
        list(argv),
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        universal_newlines=True,
        input=input_text,
        timeout=timeout,
        env=environment,
    )
    # A child receiving confidential stdin might echo it in either output stream.
    log_command_result(
        argv, process.returncode,
        process.stdout if input_text is None else "",
        process.stderr if input_text is None else "",
    )
    if check and process.returncode != 0:
        raise RuntimeError(
            "Command failed ({}): {}\n{}".format(
                process.returncode,
                " ".join(argv),
                process.stderr.strip() if input_text is None else "Child output withheld for confidential stdin",
            )
        )
    return process


def output(argv: Sequence[str], timeout: Optional[int] = None) -> str:
    """Return stripped stdout from a successful command.

    Args:
        argv: Exact command and argument vector.
        timeout: Optional timeout in seconds.

    Returns:
        Command stdout with leading/trailing whitespace removed.
    """
    return run(argv, timeout=timeout).stdout.strip()


def command_exists(name: str) -> bool:
    """Check whether an executable is available through the current ``PATH``.

    Args:
        name: Executable basename.

    Returns:
        ``True`` when the executable can be resolved.
    """
    return shutil.which(name) is not None


def require_root() -> None:
    """Require execution by UID 0.

    Raises:
        RuntimeError: If the current process is not running as root.
    """
    if os.geteuid() != 0:
        raise RuntimeError("Run mybootstrap as root from the local/VNC console.")


def prompt_bool(message: str, default: bool = True) -> bool:
    """Ask an interactive yes/no question with a deterministic default.

    Args:
        message: Human-readable question without the suffix.
        default: Value returned for an empty answer.

    Returns:
        The selected boolean value.
    """
    suffix = " [Y/n]: " if default else " [y/N]: "
    while True:
        value = input(message + suffix).strip().lower()
        if not value:
            return default
        if value in ("y", "yes", "a", "ano"):
            return True
        if value in ("n", "no", "ne"):
            return False
        print("Answer y/n.")


def prompt_secret(message: str, confirm: bool = True) -> str:
    """Read a non-empty single-line secret without echoing it to the terminal.

    Args:
        message: Prompt displayed before reading the secret.
        confirm: Require a second matching entry when true.

    Returns:
        The entered secret string.

    Raises:
        KeyboardInterrupt: If the operator aborts the prompt.
    """
    while True:
        value = getpass.getpass(message)
        if not value or any(char in value for char in "\r\n\x00"):
            print("Value must be non-empty and single-line.")
            continue
        if confirm and value != getpass.getpass("Confirm: "):
            print("Values differ.")
            continue
        return value


def validate_fqdn(value: str) -> str:
    """Validate the required server FQDN/subdomain form.

    A server hostname must contain at least three DNS labels (for example
    ``gitea.zlkl.tech``); this intentionally rejects bare domains and simple
    hostnames because the bootstrap policy requires a subdomain.

    Args:
        value: Candidate FQDN.

    Returns:
        Normalized lowercase FQDN without a trailing dot.

    Raises:
        ValueError: If the candidate is not a valid required FQDN.
    """
    normalized = value.strip().rstrip(".").lower()
    if len(normalized) > 253:
        raise ValueError("FQDN is too long")
    labels = normalized.split(".")
    if len(labels) < 3:
        raise ValueError("Use a server subdomain/FQDN with at least three labels (x.y.z)")
    label_re = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
    if any(not label_re.match(label) for label in labels):
        raise ValueError("FQDN contains an invalid DNS label")
    return normalized


def validate_port(value: str) -> int:
    """Validate a non-privileged SSH TCP port required by project policy.

    Args:
        value: Decimal port string.

    Returns:
        Parsed TCP port.

    Raises:
        ValueError: If the port is not in the inclusive range 1001..65535.
    """
    port = int(value)
    if port <= 1000 or port > 65535:
        raise ValueError("SSH port must be >1000 and <=65535")
    return port


def validate_profile_name(value: str) -> str:
    """Validate a systemd-safe OpenVPN profile name.

    Args:
        value: Candidate profile identifier.

    Returns:
        Validated identifier.

    Raises:
        ValueError: If the identifier contains unsupported characters.
    """
    normalized = value.strip()
    if not re.match(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$", normalized):
        raise ValueError("Profile name may contain only A-Z a-z 0-9 _ . -")
    return normalized


def read_os_release(path: Path = Path("/etc/os-release")) -> Dict[str, str]:
    """Parse an ``os-release`` file into a simple string mapping.

    Args:
        path: Path to the os-release file.

    Returns:
        Mapping of os-release keys to unquoted values.
    """
    result = {}  # type: Dict[str, str]
    for raw in path.read_text(encoding="utf-8").splitlines():
        if not raw or raw.startswith("#") or "=" not in raw:
            continue
        key, value = raw.split("=", 1)
        result[key] = value.strip().strip('"')
    return result


def ubuntu_major() -> int:
    """Return the detected Ubuntu major release number.

    Returns:
        Ubuntu major release (for example ``18`` or ``26``).

    Raises:
        RuntimeError: If the host is not Ubuntu or the version cannot be parsed.
    """
    info = read_os_release()
    if info.get("ID") != "ubuntu":
        raise RuntimeError("mybootstrap currently supports Ubuntu hosts only")
    try:
        major = int(info.get("VERSION_ID", "0").split(".", 1)[0])
    except ValueError:
        raise RuntimeError("Cannot parse Ubuntu VERSION_ID")
    if major < 18:
        raise RuntimeError("Ubuntu versions older than 18.04 are unsupported")
    return major


def atomic_write(
    path: Path,
    data: str,
    mode: int = 0o644,
    owner_uid: Optional[int] = None,
    owner_gid: Optional[int] = None,
) -> None:
    """Atomically replace a regular text file with controlled ownership.

    Existing files keep their owner/group unless an explicit UID/GID is supplied.
    New files inherit the effective process identity by default.  Bootstrap runs as
    root, while this default also keeps unit tests safe under an unprivileged user.

    Args:
        path: Destination path.
        data: UTF-8 text content.
        mode: POSIX file mode applied before replacement.
        owner_uid: Optional explicit numeric owner UID.
        owner_gid: Optional explicit numeric owner GID.

    Raises:
        RuntimeError: If the destination is a symbolic link.
    """
    path = Path(path)
    if path.is_symlink():
        raise RuntimeError("Refusing to overwrite symlink: {}".format(path))
    existing = path.stat() if path.exists() else None
    target_uid = owner_uid if owner_uid is not None else (existing.st_uid if existing else os.geteuid())
    target_gid = owner_gid if owner_gid is not None else (existing.st_gid if existing else os.getegid())
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, temporary = tempfile.mkstemp(prefix=".mybootstrap-", dir=str(path.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            os.fchmod(handle.fileno(), mode)
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        temporary_stat = os.stat(temporary)
        if temporary_stat.st_uid != target_uid or temporary_stat.st_gid != target_gid:
            os.chown(temporary, target_uid, target_gid)
        os.replace(temporary, str(path))
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)


def backup_file(path: Path, backup_dir: Path) -> Optional[Path]:
    """Copy an existing regular file to the per-run backup directory once.

    Args:
        path: Existing file to preserve.
        backup_dir: Backup directory created for the current bootstrap run.

    Returns:
        Backup path when a copy was made, otherwise ``None``.

    Raises:
        RuntimeError: If the source path is a symbolic link.
    """
    path = Path(path)
    if not path.exists():
        return None
    if path.is_symlink():
        raise RuntimeError("Refusing to back up symlink as regular file: {}".format(path))
    backup_dir.mkdir(parents=True, exist_ok=True)
    destination = backup_dir / path.as_posix().lstrip("/").replace("/", "__")
    if not destination.exists():
        shutil.copy2(str(path), str(destination))
    return destination


def safe_mkdir(path: Path, mode: int = 0o755) -> None:
    """Create a directory while rejecting symlink and non-directory collisions.

    Args:
        path: Directory path to create or validate.
        mode: POSIX permissions applied to the resulting directory.

    Raises:
        RuntimeError: If an unsafe existing object occupies the path.
    """
    path = Path(path)
    if path.is_symlink():
        raise RuntimeError("Refusing symlink directory: {}".format(path))
    if path.exists() and not path.is_dir():
        raise RuntimeError("Expected directory: {}".format(path))
    path.mkdir(parents=True, exist_ok=True)
    os.chmod(str(path), mode)


def load_state() -> Dict[str, object]:
    """Load persisted non-secret bootstrap state.

    Returns:
        State mapping; an empty mapping is returned when no valid state exists.
    """
    if not STATE_FILE.exists() or STATE_FILE.is_symlink():
        return {}
    try:
        with STATE_FILE.open("r", encoding="utf-8") as handle:
            value = json.load(handle)
        return value if isinstance(value, dict) else {}
    except (OSError, ValueError):
        return {}


def save_state(state: Dict[str, object]) -> None:
    """Persist non-secret bootstrap state using mode 0600 and atomic replacement.

    Args:
        state: JSON-serializable state mapping.  Secrets must never be added here.
    """
    safe_mkdir(STATE_DIR, 0o700)
    atomic_write(STATE_FILE, json.dumps(state, indent=2, sort_keys=True) + "\n", mode=0o600)


def service_exists(unit: str) -> bool:
    """Check whether systemd knows a unit and has loaded its definition.

    Args:
        unit: Exact unit name.

    Returns:
        ``True`` when systemd reports ``LoadState=loaded``.
    """
    process = run(
        ["systemctl", "show", "-p", "LoadState", "--value", unit],
        check=False,
    )
    return process.returncode == 0 and process.stdout.strip() == "loaded"


def unit_file_exists(unit: str) -> bool:
    """Check whether an installed systemd unit file exists, including templates.

    systemctl show cannot reliably probe uninstantiated template names such as
    openvpn-client@.service.  list-unit-files is the systemd API intended for
    installed unit-file discovery and includes templates.

    Args:
        unit: Exact unit-file name, including any @. template marker.

    Returns:
        True when systemctl list-unit-files reports the exact name.
    """
    process = run(
        ["systemctl", "list-unit-files", "--no-legend", "--no-pager", unit],
        check=False,
    )
    if process.returncode != 0:
        return False
    for raw in process.stdout.splitlines():
        fields = raw.split()
        if fields and fields[0] == unit:
            return True
    return False

def service_active(unit: str) -> bool:
    """Check whether a systemd unit is currently active.

    Args:
        unit: Exact unit name.

    Returns:
        ``True`` for an active unit.
    """
    return run(["systemctl", "is-active", "--quiet", unit], check=False).returncode == 0


def package_installed(name: str) -> bool:
    """Check whether a Debian package is installed in the configured state.

    Args:
        name: Debian package name.

    Returns:
        ``True`` only for ``install ok installed`` packages.
    """
    process = run(["dpkg-query", "-W", "-f=${Status}", name], check=False)
    return process.returncode == 0 and process.stdout.strip() == "install ok installed"


def package_available(name: str) -> bool:
    """Check whether APT currently exposes metadata for a package.

    Args:
        name: Debian package name.

    Returns:
        ``True`` when ``apt-cache show`` can resolve the package.
    """
    process = run(["apt-cache", "show", name], check=False)
    return process.returncode == 0 and bool(process.stdout.strip())


def apt_install(packages: Iterable[str], prevent_service_start: bool = False) -> None:
    """Install missing APT packages without shell interpolation.

    Args:
        packages: Package names to ensure are installed.
        prevent_service_start: Temporarily install ``policy-rc.d`` exit 101 so
            package post-install scripts cannot start daemons before configuration.

    Raises:
        RuntimeError: If APT installation fails or a pre-existing policy-rc.d
            cannot safely be preserved.
    """
    todo = []  # type: List[str]
    for name in packages:
        if package_installed(name):
            continue
        if package_available(name):
            todo.append(name)
        else:
            print("Package unavailable, skipping: {}".format(name))
    if not todo:
        return

    policy = Path("/usr/sbin/policy-rc.d")
    created_policy = False
    if prevent_service_start and not policy.exists():
        atomic_write(policy, "#!/bin/sh\nexit 101\n", mode=0o755)
        created_policy = True
    try:
        run(["apt-get", "install", "-y", "--no-install-recommends"] + todo)
    finally:
        if created_policy and policy.exists():
            policy.unlink()


def interface_addresses(ifname: Optional[str] = None) -> List[Tuple[str, str, int]]:
    """Return non-loopback IP addresses from ``ip -j addr``.

    Args:
        ifname: Optional interface to restrict the query.

    Returns:
        Tuples of ``(interface, address, prefix_length)`` for IPv4/IPv6.
    """
    argv = ["ip", "-j", "addr", "show"]
    if ifname:
        argv += ["dev", ifname]
    process = run(argv, check=False)
    if process.returncode != 0 or not process.stdout.strip():
        return []
    try:
        rows = json.loads(process.stdout)
    except ValueError:
        return []
    result = []  # type: List[Tuple[str, str, int]]
    for row in rows:
        name = row.get("ifname")
        if name == "lo":
            continue
        for address in row.get("addr_info", []):
            local = address.get("local")
            family = address.get("family")
            prefix = address.get("prefixlen")
            if not local or family not in ("inet", "inet6") or not isinstance(prefix, int):
                continue
            try:
                parsed = ipaddress.ip_address(local)
            except ValueError:
                continue
            if parsed.is_loopback or parsed.is_link_local:
                continue
            result.append((name, local, prefix))
    return result


def global_addresses() -> Set[str]:
    """Return globally routable addresses currently configured on the host.

    Returns:
        Set of textual global IPv4/IPv6 addresses.
    """
    result = set()  # type: Set[str]
    for _, local, _ in interface_addresses():
        try:
            parsed = ipaddress.ip_address(local)
        except ValueError:
            continue
        if not parsed.is_private and not parsed.is_loopback and not parsed.is_link_local:
            result.add(str(parsed))
    return result


def resolve_addresses(fqdn: str) -> Set[str]:
    """Resolve public DNS A/AAAA records without consulting local NSS/hosts.

    The local systemd-resolved stub may synthesize /etc/hosts entries even for
    DNS clients, so diagnostics query public recursive resolvers directly.

    Args:
        fqdn: Fully-qualified domain name.

    Returns:
        Set of valid IPv4/IPv6 answers from the first reachable public resolver.
    """
    if not command_exists("dig"):
        return set()
    for resolver in ("1.1.1.1", "8.8.8.8"):
        result = set()  # type: Set[str]
        for record_type in ("A", "AAAA"):
            process = run(
                ["dig", "+short", "@{}".format(resolver), record_type, fqdn],
                check=False,
                timeout=10,
            )
            if process.returncode != 0:
                continue
            for raw in process.stdout.splitlines():
                value = raw.strip().rstrip(".")
                try:
                    address = ipaddress.ip_address(value)
                except ValueError:
                    continue
                result.add(str(address))
        if result:
            return result
    return set()

def route_device(address: str) -> Optional[str]:
    """Determine the kernel-selected outgoing interface for one destination.

    Args:
        address: IPv4 or IPv6 destination accepted by ``ip route get``.

    Returns:
        Interface name, or ``None`` when no route can be resolved.
    """
    process = run(["ip", "route", "get", address], check=False)
    if process.returncode != 0:
        return None
    fields = process.stdout.split()
    if "dev" in fields:
        index = fields.index("dev")
        if index + 1 < len(fields):
            return fields[index + 1]
    return None


def ipv4_networks(ifname: str) -> List[ipaddress.IPv4Network]:
    """Return IPv4 networks configured on one interface.

    Args:
        ifname: Interface name.

    Returns:
        IPv4 networks derived from current addresses and prefix lengths.
    """
    result = []  # type: List[ipaddress.IPv4Network]
    for name, local, prefix in interface_addresses(ifname):
        if name != ifname:
            continue
        try:
            interface = ipaddress.ip_interface("{}/{}".format(local, prefix))
        except ValueError:
            continue
        if isinstance(interface, ipaddress.IPv4Interface):
            result.append(interface.network)
    return result


def listen_ports() -> Set[int]:
    """Return TCP listening ports parsed from ``ss``.

    Returns:
        Set of local TCP port numbers currently in LISTEN state.
    """
    process = run(["ss", "-H", "-ltn"], check=False)
    result = set()  # type: Set[int]
    if process.returncode != 0:
        return result
    for raw in process.stdout.splitlines():
        fields = raw.split()
        if len(fields) < 4:
            continue
        endpoint = fields[3]
        try:
            result.add(int(endpoint.rsplit(":", 1)[1]))
        except (IndexError, ValueError):
            continue
    return result


def ssh_effective_ports() -> List[int]:
    """Read globally effective OpenSSH server ports from ``sshd -T``.

    Returns:
        Ordered list of unique configured ports.  Empty if sshd is unavailable
        or configuration expansion fails.
    """
    if not command_exists("sshd"):
        return []
    process = run(["sshd", "-T"], check=False)
    if process.returncode != 0:
        return []
    result = []  # type: List[int]
    for raw in process.stdout.splitlines():
        if not raw.startswith("port "):
            continue
        try:
            port = int(raw.split()[1])
        except (IndexError, ValueError):
            continue
        if port not in result:
            result.append(port)
    return result


def file_mode_is(path: Path, mode: int, owner_uid: int = 0) -> bool:
    """Check that a regular file has exact owner and permission mode.

    Args:
        path: File to inspect.
        mode: Expected POSIX mode without file type bits.
        owner_uid: Expected numeric owner UID.

    Returns:
        ``True`` only when all checks match.
    """
    if not path.exists() or path.is_symlink():
        return False
    metadata = path.stat()
    return (
        stat.S_ISREG(metadata.st_mode)
        and metadata.st_uid == owner_uid
        and stat.S_IMODE(metadata.st_mode) == mode
    )
