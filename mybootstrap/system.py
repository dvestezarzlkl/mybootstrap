"""Base operating-system provisioning for mybootstrap.

This module owns only one-time bootstrap tasks: packages, locale/time, hostname,
MC/MOTD assets, initial SysApps installation, and the final pre-reboot SSH/UFW
cut-over.  Ongoing administration belongs to SysApps after provisioning.
"""

import json
import os
import pwd
import re
import stat
import time
from pathlib import Path
from typing import Dict, List, Set, Tuple

from .common import (
    BACKUP_ROOT,
    apt_install,
    atomic_write,
    backup_file,
    command_exists,
    global_addresses,
    listen_ports,
    package_available,
    prompt_bool,
    resolve_addresses,
    run,
    service_active,
    service_exists,
    ssh_effective_ports,
)
from .runtime_log import progress


ROOT = Path(__file__).resolve().parent.parent
ASSETS = ROOT / "assets"
SYSAPPS_DIR = Path("/opt/sys_apps")
SYSAPPS_REPO = "https://github.com/dvestezarzlkl/Dvestezar-Terminal-Manager-Debian-Based.git"


def create_backup_dir() -> Path:
    """Create and return a unique root-only backup directory for this run.

    Returns:
        Newly-created path under ``/var/backups/mybootstrap``.
    """
    stamp = time.strftime("%Y%m%d-%H%M%S")
    candidate = BACKUP_ROOT / stamp
    suffix = 0
    while candidate.exists():
        suffix += 1
        candidate = BACKUP_ROOT / "{}-{}".format(stamp, suffix)
    candidate.mkdir(parents=True, mode=0o700)
    os.chmod(str(candidate), 0o700)
    return candidate


def apt_update_and_packages() -> None:
    """Refresh APT metadata and install the baseline diagnostic/admin packages."""
    run(["apt-get", "update"])
    packages = [
        "ca-certificates",
        "curl",
        "wget",
        "git",
        "rsync",
        "unzip",
        "zstd",
        "mc",
        "htop",
        "bmon",
        "iftop",
        "nethogs",
        "net-tools",
        "bind9-dnsutils",
        "lsof",
        "tree",
        "ufw",
        "locales",
        "chrony",
        "apparmor-utils",
    ]
    if package_available("iotop-c"):
        packages.append("iotop-c")
    elif package_available("iotop"):
        packages.append("iotop")
    apt_install(packages)


def disable_automatic_updates(backup_dir: Path) -> None:
    """Disable automatic APT refresh/upgrade jobs while retaining manual APT use.

    Args:
        backup_dir: Per-run backup directory used before configuration changes.
    """
    config = Path("/etc/apt/apt.conf.d/99-mybootstrap-no-auto-upgrades")
    backup_file(config, backup_dir)
    atomic_write(
        config,
        """// Managed by mybootstrap: manual apt remains available.\n"
        "APT::Periodic::Enable \"0\";\n"
        "APT::Periodic::Update-Package-Lists \"0\";\n"
        "APT::Periodic::Download-Upgradeable-Packages \"0\";\n"
        "APT::Periodic::AutocleanInterval \"0\";\n"
        "APT::Periodic::Unattended-Upgrade \"0\";\n""".replace('"\n        "', ""),
        mode=0o644,
    )
    units = (
        "apt-daily.timer",
        "apt-daily.service",
        "apt-daily-upgrade.timer",
        "apt-daily-upgrade.service",
        "unattended-upgrades.service",
    )
    for unit in units:
        if service_exists(unit):
            run(["systemctl", "disable", "--now", unit], check=False)
            run(["systemctl", "mask", unit], check=False)


def configure_locale_and_time() -> None:
    """Configure Czech UTF-8 locale, Prague timezone, Chrony, and verify NTP.

    Raises:
        RuntimeError: If Chrony cannot report a synchronized source in the
        bounded verification window.
    """
    run(["locale-gen", "cs_CZ.UTF-8", "en_US.UTF-8"])
    run(["update-locale", "LANG=cs_CZ.UTF-8", "LANGUAGE=cs_CZ:cs"])
    run(["timedatectl", "set-timezone", "Europe/Prague"])

    if service_exists("systemd-timesyncd.service") and service_active("systemd-timesyncd.service"):
        run(["systemctl", "disable", "--now", "systemd-timesyncd.service"], check=False)
    if service_exists("chrony.service"):
        run(["systemctl", "enable", "--now", "chrony.service"])

    deadline = time.time() + 30.0
    synchronized = False
    last_tracking = ""
    while time.time() < deadline:
        process = run(["chronyc", "tracking"], check=False)
        last_tracking = process.stdout.strip()
        if process.returncode == 0:
            leap_normal = "Leap status     : Normal" in last_tracking
            stratum_match = re.search(r"(?m)^Stratum\s*:\s*(\d+)\s*$", last_tracking)
            if leap_normal and stratum_match and int(stratum_match.group(1)) > 0:
                synchronized = True
                break
        time.sleep(1.0)
    if not synchronized:
        raise RuntimeError("Chrony did not synchronize in time:\n{}".format(last_tracking))


def configure_hostname(fqdn: str, backup_dir: Path) -> None:
    """Set the system FQDN, update /etc/hosts, and compare public DNS.

    Args:
        fqdn: Already-validated server FQDN.
        backup_dir: Per-run backup directory.
    """
    run(["hostnamectl", "set-hostname", fqdn])
    hosts = Path("/etc/hosts")
    backup_file(hosts, backup_dir)
    old = hosts.read_text(encoding="utf-8") if hosts.exists() else ""
    short_name = fqdn.split(".", 1)[0]
    result = []  # type: List[str]
    replaced = False
    for raw in old.splitlines():
        if raw.strip().startswith("127.0.1.1"):
            if not replaced:
                result.append("127.0.1.1\t{} {}".format(fqdn, short_name))
                replaced = True
            continue
        result.append(raw)
    if not replaced:
        result.append("127.0.1.1\t{} {}".format(fqdn, short_name))
    atomic_write(hosts, "\n".join(result).rstrip() + "\n", mode=0o644)

    dns = resolve_addresses(fqdn)
    local = global_addresses()
    print("DNS A/AAAA for {}: {}".format(fqdn, ", ".join(sorted(dns)) if dns else "none"))
    print("Global addresses on host: {}".format(", ".join(sorted(local)) if local else "none"))
    if not dns:
        print("WARNING: FQDN currently does not resolve.")
    elif local and not (dns & local):
        print("WARNING: DNS does not currently point to a global address on this host.")


def configure_root_shell() -> None:
    """Ensure the root account uses ``/bin/bash`` as its login shell."""
    info = pwd.getpwnam("root")
    if info.pw_shell != "/bin/bash":
        run(["chsh", "-s", "/bin/bash", "root"])


def maybe_enable_contabo_ipv6(state: Dict[str, object]) -> Dict[str, object]:
    """Run Contabo's vendor IPv6 helper when available and IPv6 is still absent.

    Args:
        state: Non-secret bootstrap state mapping.

    Returns:
        The same mapping updated with reboot/IPv6 intent flags when applicable.
    """
    if not command_exists("enable_ipv6"):
        return state
    have_global_v6 = any(":" in address for address in global_addresses())
    if have_global_v6:
        print("Global IPv6 already present; Contabo enable_ipv6 is not required.")
        return state
    if prompt_bool("Contabo enable_ipv6 detected. Enable IPv6 now?", default=True):
        run(["enable_ipv6"])
        state["contabo_ipv6_requested"] = True
        state["reboot_required"] = True
        print("Contabo IPv6 activation staged; Contabo requires a reboot to apply it.")
    return state


def install_mc_assets(backup_dir: Path) -> None:
    """Install the cleaned root Midnight Commander menu and the supplied panels.

    Args:
        backup_dir: Per-run backup directory used to preserve existing MC files.
    """
    target_dir = Path("/root/.config/mc")
    target_dir.mkdir(parents=True, exist_ok=True)
    os.chmod(str(target_dir), 0o700)
    for name in ("menu", "panels.ini"):
        source = ASSETS / "mc" / name
        target = target_dir / name
        backup_file(target, backup_dir)
        atomic_write(target, source.read_text(encoding="utf-8"), mode=0o600)


def install_motd(backup_dir: Path) -> None:
    """Install a fast local-only MOTD and disable noisy stock dynamic entries.

    Args:
        backup_dir: Per-run backup directory.
    """
    target = Path("/etc/update-motd.d/95-mybootstrap")
    backup_file(target, backup_dir)
    atomic_write(
        target,
        (ASSETS / "motd" / "95-mybootstrap").read_text(encoding="utf-8"),
        mode=0o755,
    )

    motd_news = Path("/etc/default/motd-news")
    if motd_news.exists():
        backup_file(motd_news, backup_dir)
        text = motd_news.read_text(encoding="utf-8")
        if re.search(r"(?m)^ENABLED=", text):
            text = re.sub(r"(?m)^ENABLED=.*$", "ENABLED=0", text)
        else:
            text += "\nENABLED=0\n"
        atomic_write(motd_news, text, mode=0o644)
    if service_exists("motd-news.timer"):
        run(["systemctl", "disable", "--now", "motd-news.timer"], check=False)

    for name in (
        "02-logo",
        "10-help-text",
        "50-motd-news",
        "91-release-upgrade",
        "91-contract-ua-esm-status",
        "92-unattended-upgrades",
    ):
        path = Path("/etc/update-motd.d") / name
        if path.exists() and not path.is_symlink():
            backup_file(path, backup_dir)
            os.chmod(str(path), stat.S_IMODE(path.stat().st_mode) & ~0o111)


def _version_tuple(tag: str) -> Tuple[int, ...]:
    """Convert a ``sys-apps-vX.Y.Z`` tag to an integer tuple for sorting.

    Args:
        tag: Release tag name.

    Returns:
        Tuple of numeric version components.

    Raises:
        ValueError: If the tag does not match the release naming contract.
    """
    match = re.match(r"^sys-apps-v(\d+(?:\.\d+)*)$", tag)
    if not match:
        raise ValueError("Invalid SysApps release tag: {}".format(tag))
    return tuple(int(part) for part in match.group(1).split("."))


def _latest_sysapps_tag() -> str:
    """Resolve the newest immutable SysApps release tag from the remote.

    Returns:
        Highest semantic ``sys-apps-v*`` tag.

    Raises:
        RuntimeError: If no valid release tag can be discovered.
    """
    process = run(["git", "ls-remote", "--tags", "--refs", SYSAPPS_REPO, "sys-apps-v*"])
    tags = []  # type: List[str]
    for raw in process.stdout.splitlines():
        fields = raw.split()
        if len(fields) != 2 or not fields[1].startswith("refs/tags/"):
            continue
        tag = fields[1][len("refs/tags/") :]
        try:
            _version_tuple(tag)
        except ValueError:
            continue
        tags.append(tag)
    if not tags:
        raise RuntimeError("No valid SysApps release tags found")
    return sorted(tags, key=_version_tuple)[-1]


def install_sysapps() -> None:
    """Install the latest stable tagged SysApps release into ``/opt/sys_apps``.

    Existing valid installations are preserved.  A conflicting ``/opt/sys_apps``
    path is treated as an error instead of being deleted or overwritten.

    Raises:
        RuntimeError: If an existing path is not a valid checkout, release
        metadata is inconsistent, or setup fails.
    """
    if SYSAPPS_DIR.exists():
        if not (SYSAPPS_DIR / ".git").exists() or not (SYSAPPS_DIR / "setup.sh").exists():
            raise RuntimeError("/opt/sys_apps exists but is not a valid SysApps checkout")
        print("Existing SysApps checkout preserved: {}".format(SYSAPPS_DIR))
        return

    tag = _latest_sysapps_tag()
    run(
        [
            "git",
            "clone",
            "--depth",
            "1",
            "--branch",
            tag,
            "--no-recurse-submodules",
            SYSAPPS_REPO,
            str(SYSAPPS_DIR),
        ],
        timeout=300,
    )
    release_file = SYSAPPS_DIR / "release.json"
    if not release_file.exists():
        raise RuntimeError("SysApps release tag has no release.json")
    release = json.loads(release_file.read_text(encoding="utf-8"))
    expected_tag = "sys-apps-v{}".format(release.get("version"))
    if expected_tag != tag:
        raise RuntimeError("SysApps tag/release.json mismatch: {} vs {}".format(tag, expected_tag))
    run(["bash", str(SYSAPPS_DIR / "setup.sh"), "--no-run"], timeout=1200)
    launcher = Path("/usr/local/bin/sys_apps")
    if not launcher.is_symlink():
        raise RuntimeError("SysApps setup did not create /usr/local/bin/sys_apps symlink")
    print("SysApps stable release installed: {}".format(tag))


def _sshd_include_active(text: str) -> bool:
    """Detect an active global Include that covers ``sshd_config.d``.

    Args:
        text: Main ``sshd_config`` content.

    Returns:
        ``True`` when the managed drop-in directory is included before Match.
    """
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if line.lower().startswith("match "):
            break
        if line.lower().startswith("include ") and "sshd_config.d" in line:
            return True
    return False


def _rewrite_global_sshd_directives(text: str, port: int) -> str:
    """Replace global SSH access directives while preserving Match blocks.

    Args:
        text: Existing main sshd configuration.
        port: Desired non-privileged SSH port.

    Returns:
        Updated main configuration text with one managed global block.
    """
    managed_begin = "# BEGIN mybootstrap SSH"
    managed_end = "# END mybootstrap SSH"
    lines = text.splitlines()
    output_lines = []  # type: List[str]
    in_existing_block = False
    in_global_scope = True
    inserted = False

    def managed_block() -> List[str]:
        """Build the managed SSH configuration block for the selected port."""
        return [
            managed_begin,
            "Port {}".format(port),
            "PermitRootLogin prohibit-password",
            "PubkeyAuthentication yes",
            managed_end,
        ]

    for raw in lines:
        stripped = raw.strip()
        if stripped == managed_begin:
            in_existing_block = True
            continue
        if in_existing_block:
            if stripped == managed_end:
                in_existing_block = False
            continue
        if in_global_scope and stripped and not stripped.startswith("#") and stripped.lower().startswith("match "):
            if not inserted:
                output_lines.extend([""] + managed_block() + [""])
                inserted = True
            in_global_scope = False
        if in_global_scope and re.match(
            r"^\s*(Port|PermitRootLogin|PubkeyAuthentication)\b",
            raw,
            re.IGNORECASE,
        ):
            output_lines.append("# mybootstrap disabled previous: " + raw)
        else:
            output_lines.append(raw)
    if not inserted:
        output_lines.extend([""] + managed_block())
    return "\n".join(output_lines).rstrip() + "\n"


def _public_key_identity(line: str) -> str:
    """Extract the algorithm and body of an unqualified SSH public-key line.

    Args:
        line: A public-key or authorized_keys line.

    Returns:
        Identity without comment, or an empty string for unsupported lines.
    """
    fields = line.strip().split()
    if len(fields) < 2:
        return ""
    if not (fields[0] in ("ssh-rsa", "ssh-ed25519") or fields[0].startswith("ecdsa-sha2-")):
        return ""
    return " ".join(fields[:2])


def root_authorized_key_status(
    ssh_dir: Path = Path("/root/.ssh"),
    key_path: Path = ASSETS / "ssh" / "root_authorized_key.pub",
) -> Tuple[bool, str]:
    """Read back the bundled root key and its authorization file permissions.

    Args:
        ssh_dir: Root SSH directory (overridable for verification tests).
        key_path: Bundled public key asset.

    Returns:
        Pair of verified presence/permissions and a non-secret diagnostic.
    """
    target = ssh_dir / "authorized_keys"
    try:
        if key_path.is_symlink() or not key_path.is_file():
            return False, "bundled public key missing or unsafe"
        expected = _public_key_identity(key_path.read_text(encoding="utf-8"))
        if not expected:
            return False, "bundled public key invalid"
        if ssh_dir.is_symlink() or target.is_symlink():
            return False, "unsafe symlink in root SSH path"
        if not target.is_file():
            return False, "missing; scheduled for final import"
        if not any(_public_key_identity(line) == expected
                   for line in target.read_text(encoding="utf-8").splitlines()):
            return False, "bundled key not authorized; scheduled for final import"
        for path, mode in ((ssh_dir, 0o700), (target, 0o600)):
            info = path.stat()
            if info.st_uid != 0 or info.st_gid != 0 or stat.S_IMODE(info.st_mode) != mode:
                return False, "key present; root ownership/permissions need repair"
    except (OSError, UnicodeError):
        return False, "unable to read root key state"
    return True, "present; root ownership and permissions verified"


def install_root_authorized_key(backup_dir: Path) -> None:
    """Import the administrator public key once, preserve others, and verify it.

    Args:
        backup_dir: Per-run backup directory.

    Raises:
        RuntimeError: If the key, target paths or read-back verification fail.
    """
    ssh_dir = Path("/root/.ssh")
    target = ssh_dir / "authorized_keys"
    if ssh_dir.is_symlink() or target.is_symlink():
        raise RuntimeError("Refusing symlink in root SSH path")
    if target.exists() and not target.is_file():
        raise RuntimeError("Root authorized_keys is not a regular file")
    key_path = ASSETS / "ssh" / "root_authorized_key.pub"
    key = key_path.read_text(encoding="utf-8").strip()
    key_identity = _public_key_identity(key)
    if not key_identity or len(key.splitlines()) != 1:
        raise RuntimeError("Bundled root public key has an unsupported format")
    run(["ssh-keygen", "-l", "-f", str(key_path)])
    verified, _ = root_authorized_key_status()
    if verified:
        progress("[SSH] Root public key already authorized; import skipped.")
        return
    ssh_dir.mkdir(parents=True, exist_ok=True)
    os.chown(str(ssh_dir), 0, 0)
    os.chmod(str(ssh_dir), 0o700)
    backup_file(target, backup_dir)
    lines = target.read_text(encoding="utf-8").splitlines() if target.exists() else []
    if not any(_public_key_identity(line) == key_identity for line in lines):
        lines.append(key)
        atomic_write(target, "\n".join(lines).rstrip() + "\n", mode=0o600, owner_uid=0, owner_gid=0)
        progress("[SSH] Root public key imported; existing keys preserved.")
    else:
        os.chown(str(target), 0, 0)
        os.chmod(str(target), 0o600)
        progress("[SSH] Existing root key retained; permissions repaired.")
    verified, detail = root_authorized_key_status()
    if not verified:
        raise RuntimeError("Root authorized_keys verification failed: {}".format(detail))
    progress("[SSH] Root public key read-back: OK (root:root, 0700/0600).")


def _comment_global_sshd_directives(
    path: Path,
    backup_dir: Path,
    names: Set[str],
) -> None:
    """Comment selected active global sshd directives before the first Match.

    Args:
        path: sshd configuration file to inspect.
        backup_dir: Per-run backup directory.
        names: Lowercase directive names to neutralize.
    """
    if not path.exists() or path.is_symlink():
        return
    text = path.read_text(encoding="utf-8")
    lines = []  # type: List[str]
    changed = False
    global_scope = True
    for raw in text.splitlines():
        stripped = raw.strip()
        if global_scope and stripped and not stripped.startswith("#") and stripped.lower().startswith("match "):
            global_scope = False
        directive = stripped.split(None, 1)[0].lower() if stripped and not stripped.startswith("#") else ""
        if global_scope and directive in names:
            lines.append("# mybootstrap disabled previous: " + raw)
            changed = True
        else:
            lines.append(raw)
    if changed:
        backup_file(path, backup_dir)
        atomic_write(path, "\n".join(lines).rstrip() + "\n", mode=stat.S_IMODE(path.stat().st_mode))


def configure_sshd_port(port: int, backup_dir: Path) -> None:
    """Stage root key-only SSH and the selected port without restarting sshd.

    Args:
        port: Desired non-privileged SSH port.
        backup_dir: Per-run backup directory.

    Raises:
        RuntimeError: If the port collides with another current listener or
        sshd validation does not resolve exclusively to the requested port.
    """
    current_ports = ssh_effective_ports()
    listeners = listen_ports()
    if port in listeners and port not in current_ports:
        raise RuntimeError("Selected SSH port {} is already in use".format(port))

    main = Path("/etc/ssh/sshd_config")
    if not main.exists():
        raise RuntimeError("Missing /etc/ssh/sshd_config")
    main_text = main.read_text(encoding="utf-8")
    if _sshd_include_active(main_text):
        managed = Path("/etc/ssh/sshd_config.d/00-00-mybootstrap.conf")
        names = set(["port", "permitrootlogin", "pubkeyauthentication"])
        _comment_global_sshd_directives(main, backup_dir, names)
        dropin_dir = Path("/etc/ssh/sshd_config.d")
        if dropin_dir.exists():
            for other in sorted(dropin_dir.glob("*.conf")):
                if other != managed:
                    _comment_global_sshd_directives(other, backup_dir, names)
        old_managed = Path("/etc/ssh/sshd_config.d/00-mybootstrap.conf")
        if old_managed.exists() and old_managed != managed:
            backup_file(old_managed, backup_dir)
            old_managed.unlink()
        backup_file(managed, backup_dir)
        atomic_write(
            managed,
            "# Managed by mybootstrap\nPort {}\nPermitRootLogin prohibit-password\nPubkeyAuthentication yes\n".format(port),
            mode=0o644,
        )
    else:
        backup_file(main, backup_dir)
        atomic_write(main, _rewrite_global_sshd_directives(main_text, port), mode=0o600)

    run(["sshd", "-t"])
    effective = ssh_effective_ports()
    if set(effective) != set([port]):
        raise RuntimeError("sshd effective ports are not exclusive: {}".format(effective))
    effective_text = run(["sshd", "-T"]).stdout
    if "permitrootlogin without-password" not in effective_text and "permitrootlogin prohibit-password" not in effective_text:
        raise RuntimeError("sshd effective PermitRootLogin is not key-only")
    if "pubkeyauthentication yes" not in effective_text:
        raise RuntimeError("sshd effective PubkeyAuthentication is not enabled")

    if service_exists("ssh.socket"):
        socket_dropin = Path("/etc/systemd/system/ssh.socket.d/20-mybootstrap-port.conf")
        backup_file(socket_dropin, backup_dir)
        atomic_write(
            socket_dropin,
            "[Socket]\nListenStream=\nListenStream={}\n".format(port),
            mode=0o644,
        )
        run(["systemctl", "daemon-reload"])
    print("SSH port/key policy staged. ssh/ssh.socket was not restarted.")


def _ensure_ufw_ipv6(backup_dir: Path) -> None:
    """Ensure UFW manages IPv6 rules as well as IPv4.

    Args:
        backup_dir: Per-run backup directory.
    """
    defaults = Path("/etc/default/ufw")
    if not defaults.exists():
        return
    text = defaults.read_text(encoding="utf-8")
    if re.search(r"(?m)^IPV6=yes\s*$", text):
        return
    backup_file(defaults, backup_dir)
    if re.search(r"(?m)^IPV6=", text):
        text = re.sub(r"(?m)^IPV6=.*$", "IPV6=yes", text)
    else:
        text += "\nIPV6=yes\n"
    atomic_write(defaults, text, mode=0o644)


def configure_ufw(port: int, state: Dict[str, object], backup_dir: Path) -> None:
    """Apply a conservative UFW policy for SSH and optional VPN-bound Samba.

    Existing UFW configuration is never reset.  Broad port 22/OpenSSH rules are
    removed only after the selected SSH port has been allowed.  Existing broad
    SMB/445 rules cause an abort because a root-equivalent share must never be
    exposed outside the verified VPN path.

    Args:
        port: Final SSH port.
        state: Bootstrap state containing optional Samba VPN information.
        backup_dir: Per-run backup directory.

    Raises:
        RuntimeError: If an unsafe active firewall policy is detected.
    """
    _ensure_ufw_ipv6(backup_dir)
    before = run(["ufw", "status", "verbose"], check=False).stdout
    active = before.startswith("Status: active")
    if active and "Default: allow (incoming)" in before:
        raise RuntimeError("Existing active UFW has default incoming ALLOW; review manually")

    if state.get("samba_root_share"):
        interface = str(state.get("samba_vpn_interface", ""))
        network = str(state.get("samba_vpn_network", ""))
        numbered = run(["ufw", "status", "numbered"], check=False).stdout
        for raw in numbered.splitlines():
            if "445" in raw and "ALLOW" in raw and interface not in raw and network not in raw:
                raise RuntimeError("Existing broad SMB/445 UFW rule detected: {}".format(raw.strip()))

    if not active:
        run(["ufw", "default", "deny", "incoming"])
        run(["ufw", "default", "allow", "outgoing"])

    run(["ufw", "allow", "{}/tcp".format(port), "comment", "mybootstrap SSH"])

    if state.get("samba_root_share"):
        interface = str(state["samba_vpn_interface"])
        network = str(state["samba_vpn_network"])
        run(
            [
                "ufw",
                "allow",
                "in",
                "on",
                interface,
                "from",
                network,
                "to",
                "any",
                "port",
                "445",
                "proto",
                "tcp",
                "comment",
                "mybootstrap Samba VPN",
            ]
        )

    for old_rule in ("22/tcp", "OpenSSH"):
        run(["ufw", "--force", "delete", "allow", old_rule], check=False)
    if not active:
        run(["ufw", "--force", "enable"])
    else:
        run(["ufw", "reload"])
    print(run(["ufw", "status", "verbose"]).stdout.rstrip())


def finalize_access(
    port: int,
    state: Dict[str, object],
    backup_dir: Path,
) -> Dict[str, object]:
    """Perform the final pre-reboot root-key, SSH-port, and UFW cut-over.

    Args:
        port: Final SSH port.
        state: Mutable non-secret bootstrap state.
        backup_dir: Per-run backup directory.

    Returns:
        Updated state marking the staged access policy and reboot requirement.
    """
    progress("[SSH] Checking/importing root administrator public key...")
    install_root_authorized_key(backup_dir)
    progress("[SSH] Validating staged SSH port and root key-only policy...")
    configure_sshd_port(port, backup_dir)
    progress("[UFW] Applying final access policy...")
    configure_ufw(port, state, backup_dir)
    state["ssh_port"] = port
    state["root_key_installed"] = True
    state["reboot_required"] = True
    return state
