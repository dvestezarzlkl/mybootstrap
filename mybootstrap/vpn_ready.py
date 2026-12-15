"""Standalone bounded VPN readiness guard used by the Samba systemd unit.

OpenVPN systemd active state can precede tunnel address assignment. This
module is copied as a standalone standard-library-only script during bootstrap.
"""

import ipaddress
import json
import re
import subprocess
import sys
import time
from typing import Sequence


def has_vpn_address(interface: str, expected: ipaddress.IPv4Interface) -> bool:
    """Check the exact IPv4 host/prefix used for the Samba bind.

    Args:
        interface: Exact previously verified OpenVPN interface name.
        expected: Expected local VPN IPv4 host/prefix.

    Returns:
        True only when the exact expected address and prefix are assigned.
    """
    try:
        process = subprocess.run(
            ["ip", "-j", "addr", "show", "dev", interface],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            universal_newlines=True, timeout=5,
        )
        if process.returncode:
            return False
        for row in json.loads(process.stdout):
            if row.get("ifname") != interface:
                continue
            for addr in row.get("addr_info", []):
                if addr.get("family") != "inet":
                    continue
                actual = ipaddress.IPv4Interface("{}/{}".format(addr["local"], addr["prefixlen"]))
                if actual == expected:
                    return True
    except (OSError, ValueError, KeyError, subprocess.TimeoutExpired):
        return False
    return False


def main(argv: Sequence[str]) -> int:
    """Wait for the expected VPN interface/address before starting smbd.

    Args:
        argv: Interface name followed by expected local IPv4 host/prefix.

    Returns:
        Zero when the tunnel is ready; one on timeout; two on invalid input.
    """
    if len(argv) != 2 or not re.fullmatch(r"[A-Za-z0-9_.-]{1,15}", argv[0]):
        return 2
    interface = argv[0]
    try:
        expected = ipaddress.IPv4Interface(argv[1])
        if expected.ip in (expected.network.network_address, expected.network.broadcast_address):
            return 2
    except ValueError:
        return 2
    started = time.monotonic()
    next_notice = started
    while time.monotonic() - started < 120.0:
        if has_vpn_address(interface, expected):
            print("VPN {} ready on {}".format(interface, expected), flush=True)
            return 0
        now = time.monotonic()
        if now >= next_notice:
            print("Waiting for VPN {} on {} ({} s)".format(interface, expected, int(now - started)), flush=True)
            next_notice = now + 5.0
        time.sleep(1.0)
    print("VPN {} did not become ready on {}; rerun bootstrap if its address changed".format(interface, expected), file=sys.stderr)
    return 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
