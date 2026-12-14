from __future__ import print_function

import errno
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

STATE_DIR = Path("/var/lib/mybootstrap")
STATE_FILE = STATE_DIR / "state.json"
BACKUP_ROOT = Path("/var/backups/mybootstrap")


def run(argv, check=True, input_text=None, timeout=None):
    kwargs = {
        "stdin": subprocess.PIPE if input_text is not None else None,
        "stdout": subprocess.PIPE,
        "stderr": subprocess.PIPE,
        "universal_newlines": True,
    }
    if input_text is not None:
        kwargs["input"] = input_text
    if timeout is not None:
        kwargs["timeout"] = timeout
    proc = subprocess.run(argv, **kwargs)
    if check and proc.returncode != 0:
        raise RuntimeError("Command failed ({}): {}\n{}".format(proc.returncode, " ".join(argv), proc.stderr.strip()))
    return proc


def output(argv, check=True, timeout=None):
    return run(argv, check=check, timeout=timeout).stdout.strip()


def which(name):
    return shutil.which(name)


def require_root():
    if os.geteuid() != 0:
        raise RuntimeError("Run this bootstrap as root from the local/VNC console.")


def prompt_bool(message, default=True):
    suffix = " [Y/n]: " if default else " [y/N]: "
    while True:
        value = input(message + suffix).strip().lower()
        if not value:
            return default
        if value in ("y", "yes"):
            return True
        if value in ("n", "no"):
            return False
        print("Please answer y or n.")


def prompt_secret(message, confirm=True):
    while True:
        value = getpass.getpass(message)
        if not value or any(ch in value for ch in "\r\n\x00"):
            print("Value must be non-empty and one line.")
            continue
        if confirm:
            again = getpass.getpass("Confirm: ")
            if value != again:
                print("Values differ.")
                continue
        return value


def validate_fqdn(value):
    value = value.strip().rstrip(".").lower()
    if len(value) > 253:
        raise ValueError("FQDN is too long")
    labels = value.split(".")
    if len(labels) < 3:
        raise ValueError("Use a real subdomain/FQDN with at least three labels (x.y.z)")
    rx = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
    if any(not rx.match(label) for label in labels):
        raise ValueError("Invalid FQDN")
    return value


def validate_port(value):
    port = int(value)
    if port <= 1000 or port > 65535:
        raise ValueError("SSH port must be >1000 and <=65535")
    return port


def validate_profile_name(value):
    value = value.strip()
    if not re.match(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$", value):
        raise ValueError("Profile name may contain only A-Z a-z 0-9 _ . -")
    return value


def read_os_release(path="/etc/os-release"):
    data = {}
    with open(path, "r") as handle:
        for raw in handle:
            raw = raw.strip()
            if not raw or raw.startswith("#") or "=" not in raw:
                continue
            key, value = raw.split("=", 1)
            data[key] = value.strip().strip('"')
    return data


def ubuntu_major():
    info = read_os_release()
    if info.get("ID") != "ubuntu":
        raise RuntimeError("This bootstrap currently supports Ubuntu only.")
    try:
        return int(info.get("VERSION_ID", "0").split(".", 1)[0])
    except ValueError:
        raise RuntimeError("Cannot parse Ubuntu VERSION_ID")


def atomic_write(path, data, mode=0o644, owner_uid=0, owner_gid=0):
    path = Path(path)
    if path.exists() and path.is_symlink():
        raise RuntimeError("Refusing to overwrite symlink: {}".format(path))
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix=".mybootstrap-", dir=str(path.parent))
    try:
        with os.fdopen(fd, "w") as handle:
            os.fchmod(handle.fileno(), mode)
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        os.chown(tmp, owner_uid, owner_gid)
        os.replace(tmp, str(path))
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)


def backup_file(path, backup_dir):
    path = Path(path)
    if not path.exists() or path.is_symlink():
        return None
    backup_dir = Path(backup_dir)
    backup_dir.mkdir(parents=True, exist_ok=True)
    dest = backup_dir / path.as_posix().lstrip("/").replace("/", "__")
    if not dest.exists():
        shutil.copy2(str(path), str(dest))
    return dest


def load_state():
    if not STATE_FILE.exists():
        return {}
    try:
        with STATE_FILE.open("r") as handle:
            return json.load(handle)
    except Exception:
        return {}


def save_state(state):
    STATE_DIR.mkdir(parents=True, exist_ok=True)
    atomic_write(STATE_FILE, json.dumps(state, indent=2, sort_keys=True) + "\n", mode=0o600)


def command_exists(name):
    return which(name) is not None


def service_exists(unit):
    if not command_exists("systemctl"):
        return False
    proc = run(["systemctl", "show", "-p", "LoadState", "--value", unit], check=False)
    return proc.returncode == 0 and proc.stdout.strip() == "loaded"


def service_active(unit):
    proc = run(["systemctl", "is-active", "--quiet", unit], check=False)
    return proc.returncode == 0


def package_installed(name):
    proc = run(["dpkg-query", "-W", "-f=${Status}", name], check=False)
    return proc.returncode == 0 and proc.stdout.strip() == "install ok installed"


def package_available(name):
    proc = run(["apt-cache", "show", name], check=False)
    return proc.returncode == 0 and bool(proc.stdout.strip())


def apt_install(packages):
    todo = []
    for name in packages:
        if package_installed(name):
            continue
        if package_available(name):
            todo.append(name)
        else:
            print("Package not available, skipping: {}".format(name))
    if todo:
        print("Installing packages: {}".format(" ".join(todo)))
        run(["apt-get", "install", "-y", "--no-install-recommends"] + todo)


def apt_install_no_start(packages):
    policy = Path("/usr/sbin/policy-rc.d")
    created = False
    if not policy.exists():
        atomic_write(policy, "#!/bin/sh\nexit 101\n", mode=0o755)
        created = True
    try:
        apt_install(packages)
    finally:
        if created and policy.exists():
            policy.unlink()


def systemd_enable_now(unit):
    run(["systemctl", "enable", "--now", unit])


def get_ip_json(args):
    proc = run(["ip", "-j"] + args, check=False)
    if proc.returncode != 0 or not proc.stdout.strip():
        return []
    try:
        return json.loads(proc.stdout)
    except ValueError:
        return []


def interface_addresses(ifname=None):
    args = ["addr", "show"]
    if ifname:
        args += ["dev", ifname]
    result = []
    for item in get_ip_json(args):
        name = item.get("ifname")
        if name == "lo":
            continue
        for addr in item.get("addr_info", []):
            local = addr.get("local")
            family = addr.get("family")
            prefix = addr.get("prefixlen")
            if not local or family not in ("inet", "inet6"):
                continue
            try:
                ip = ipaddress.ip_address(local)
            except ValueError:
                continue
            if ip.is_loopback or ip.is_link_local:
                continue
            result.append((name, local, prefix))
    return result


def global_addresses():
    result = set()
    for _, local, _ in interface_addresses():
        try:
            ip = ipaddress.ip_address(local)
        except ValueError:
            continue
        if not ip.is_private and not ip.is_loopback and not ip.is_link_local:
            result.add(str(ip))
    return result


def resolve_addresses(fqdn):
    result = set()
    try:
        for item in socket.getaddrinfo(fqdn, None, socket.AF_UNSPEC, socket.SOCK_STREAM):
            result.add(item[4][0].split("%", 1)[0])
    except socket.gaierror:
        pass
    return result


def route_device(address):
    proc = run(["ip", "route", "get", address], check=False)
    if proc.returncode != 0:
        return None
    fields = proc.stdout.split()
    if "dev" in fields:
        index = fields.index("dev")
        if index + 1 < len(fields):
            return fields[index + 1]
    return None


def network_for_interface(ifname):
    for name, local, prefix in interface_addresses(ifname):
        if name != ifname:
            continue
        try:
            return ipaddress.ip_interface("{}/{}".format(local, prefix)).network
        except ValueError:
            pass
    return None


def list_listen_ports():
    proc = run(["ss", "-H", "-ltn"], check=False)
    ports = set()
    if proc.returncode != 0:
        return ports
    for line in proc.stdout.splitlines():
        fields = line.split()
        if len(fields) < 4:
            continue
        address = fields[3]
        if ":" in address:
            try:
                ports.add(int(address.rsplit(":", 1)[1]))
            except ValueError:
                pass
    return ports


def ssh_effective_ports():
    if not command_exists("sshd"):
        return []
    proc = run(["sshd", "-T"], check=False)
    ports = []
    for line in proc.stdout.splitlines():
        if line.startswith("port "):
            try:
                ports.append(int(line.split()[1]))
            except (IndexError, ValueError):
                pass
    return ports


def safe_mkdir(path, mode=0o755):
    path = Path(path)
    if path.is_symlink():
        raise RuntimeError("Refusing symlink directory: {}".format(path))
    if path.exists() and not path.is_dir():
        raise RuntimeError("Expected directory: {}".format(path))
    path.mkdir(parents=True, exist_ok=True)
    os.chmod(str(path), mode)


def ensure_line(path, line, mode=0o644):
    path = Path(path)
    text = path.read_text() if path.exists() else ""
    lines = text.splitlines()
    if line in lines:
        return False
    new = text.rstrip("\n")
    if new:
        new += "\n"
    new += line + "\n"
    atomic_write(path, new, mode=mode)
    return True
