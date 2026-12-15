"""Focused unit tests for deterministic, non-mutating mybootstrap helpers."""

import ast
import ipaddress
import os
import pty
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

from mybootstrap.cifs import _ensure_mountpoint, _legacy_shutdown_script, _mounted_source, parse_fstab, render_entry
from mybootstrap.common import resolve_addresses, run, unit_file_exists, validate_fqdn, validate_port, validate_profile_name
from mybootstrap.openvpn import (
    _changed_vpn_interfaces,
    _determine_vpn_interface,
    _layout,
    _profile_sha256,
    _profile_summary_lines,
    _prompt_profile_action,
    _read_hidden_tty_paste,
    _service_failure_details,
    configure_openvpn,
    validate_onefile,
)
from mybootstrap.samba import (SMB_ACCESS_CONF, SMB_CONF, _allow_split_config_apparmor, _samba_failure_details,
                               _select_vpn_address, _samba_listeners, samba_listener_problem,
                               render_config, render_config_files)
from mybootstrap.runtime_log import _safe_argv
from mybootstrap.system import _comment_global_sshd_directives, _rewrite_global_sshd_directives, _version_tuple, root_authorized_key_status
from mybootstrap.vpn_ready import has_vpn_address


class RuntimeLoggingTests(unittest.TestCase):
    """Verify audit logging redacts secrets from command vectors."""

    def test_safe_argv_redacts_secret_options(self) -> None:
        """Redact both split and equals-form secret command arguments."""
        rendered = _safe_argv([
            "tool",
            "--password",
            "secret-one",
            "--token=secret-two",
            "--safe",
            "visible",
        ])
        self.assertNotIn("secret-one", rendered)
        self.assertNotIn("secret-two", rendered)
        self.assertIn("--password <redacted>", rendered)
        self.assertIn("--token=<redacted>", rendered)
        self.assertIn("--safe visible", rendered)

class SubprocessTests(unittest.TestCase):
    """Exercise real confidential stdin delivery and output redaction."""

    def test_run_accepts_stdin(self) -> None:
        """subprocess.run owns its stdin pipe when input is supplied."""
        with mock.patch("mybootstrap.common.log_command_result") as logged:
            result = run([sys.executable, "-c", "import sys; sys.stdout.write(sys.stdin.read())"],
                         input_text="synthetic-input\n")
        self.assertEqual(result.stdout, "synthetic-input\n")
        self.assertEqual(logged.call_args[0][2:], ("", ""))

    def test_confidential_input_error_omits_child_output(self) -> None:
        """Prevent an echoing subprocess from leaking confidential input."""
        with mock.patch("mybootstrap.common.log_command_result") as logged:
            with self.assertRaises(RuntimeError) as error:
                run([sys.executable, "-c", "import sys; sys.stderr.write(sys.stdin.read()); sys.exit(1)"],
                    input_text="synthetic-secret")
        self.assertNotIn("synthetic-secret", str(error.exception))
        self.assertEqual(logged.call_args[0][2:], ("", ""))


class RootKeyTests(unittest.TestCase):
    """Verify the read-only root key preflight and final check."""

    def test_missing_and_present_key(self) -> None:
        """Distinguish a missing key from a matching key and ownership state."""
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            key_path = directory / "fixture.pub"
            key_path.write_text("ssh-ed25519 ZmFrZQ== fixture\n", encoding="utf-8")
            ssh_dir = directory / "ssh"
            ssh_dir.mkdir(mode=0o700)
            ok, detail = root_authorized_key_status(ssh_dir, key_path)
            self.assertFalse(ok)
            self.assertIn("missing", detail)
            target = ssh_dir / "authorized_keys"
            target.write_text("ssh-ed25519 ZmFrZQ== other-comment\n", encoding="utf-8")
            target.chmod(0o600)
            ok, detail = root_authorized_key_status(ssh_dir, key_path)
            self.assertEqual(ok, os.geteuid() == 0 and os.getegid() == 0)
            self.assertIn("present", detail)
            target.chmod(0o644)
            self.assertFalse(root_authorized_key_status(ssh_dir, key_path)[0])


class VpnReadyTests(unittest.TestCase):
    """Ensure Samba waits for an address rather than only an interface."""

    def test_tunnel_must_have_exact_expected_address(self) -> None:
        """Fail closed if a reconnect assigns a different IP or prefix."""
        expected = ipaddress.IPv4Interface("192.0.2.25/24")
        payload = '[{"ifname":"tun0","addr_info":[{"family":"inet","local":"192.0.2.25","prefixlen":24}]}]'
        result = subprocess.CompletedProcess(["ip"], 0, payload, "")
        with mock.patch("mybootstrap.vpn_ready.subprocess.run", return_value=result):
            self.assertTrue(has_vpn_address("tun0", expected))
            self.assertFalse(has_vpn_address("tun1", expected))
            self.assertFalse(has_vpn_address("tun0", ipaddress.IPv4Interface("192.0.2.26/24")))
            self.assertFalse(has_vpn_address("tun0", ipaddress.IPv4Interface("192.0.2.25/25")))


class ValidationTests(unittest.TestCase):
    """Verify operator input validation contracts."""

    def test_fqdn_requires_subdomain(self) -> None:
        """Require at least three valid DNS labels."""
        self.assertEqual(validate_fqdn("Gitea.ZLKL.Tech."), "gitea.zlkl.tech")
        with self.assertRaises(ValueError):
            validate_fqdn("zlkl.tech")
        with self.assertRaises(ValueError):
            validate_fqdn("bad_name.zlkl.tech")

    def test_ssh_port_is_non_privileged(self) -> None:
        """Reject port 22, privileged ports, and out-of-range values."""
        self.assertEqual(validate_port("2222"), 2222)
        for value in ("22", "1000", "65536"):
            with self.assertRaises(ValueError):
                validate_port(value)

    def test_openvpn_profile_name_is_systemd_safe(self) -> None:
        """Allow expected instance names and reject traversal-like input."""
        self.assertEqual(validate_profile_name("zlkl-main"), "zlkl-main")
        with self.assertRaises(ValueError):
            validate_profile_name("../bad")


class RuntimeProbeTests(unittest.TestCase):
    """Verify capability discovery used by real Ubuntu bootstrap runs."""

    def test_template_unit_probe_uses_list_unit_files(self) -> None:
        """Discover an uninstantiated systemd template through unit-file state."""
        completed = subprocess.CompletedProcess(
            ["systemctl"],
            0,
            "openvpn-client@.service enabled\n",
            "",
        )
        with mock.patch("mybootstrap.common.run", return_value=completed) as mocked_run:
            self.assertTrue(unit_file_exists("openvpn-client@.service"))
        argv = mocked_run.call_args[0][0]
        self.assertIn("list-unit-files", argv)
        self.assertIn("openvpn-client@.service", argv)

    def test_openvpn_layout_prefers_modern_client_template(self) -> None:
        """Select /etc/openvpn/client when the modern template is installed."""
        with mock.patch(
            "mybootstrap.openvpn.unit_file_exists",
            side_effect=lambda unit: unit == "openvpn-client@.service",
        ):
            directory, template = _layout()
        self.assertEqual(directory, Path("/etc/openvpn/client"))
        self.assertEqual(template, "openvpn-client@{}.service")

    def test_dns_resolution_bypasses_hosts_file(self) -> None:
        """Use dig A/AAAA answers and ignore non-address/CNAME output."""
        answers = [
            subprocess.CompletedProcess(
                ["dig"],
                0,
                "gitea.example.net.\n144.91.74.179\n",
                "",
            ),
            subprocess.CompletedProcess(
                ["dig"],
                0,
                "2a02:c207:2384:3087::1\n",
                "",
            ),
        ]
        with mock.patch("mybootstrap.common.command_exists", return_value=True):
            with mock.patch("mybootstrap.common.run", side_effect=answers) as mocked_run:
                resolved = resolve_addresses("gitea.zlkl.tech")
        self.assertEqual(
            resolved,
            set(["144.91.74.179", "2a02:c207:2384:3087::1"]),
        )
        self.assertEqual(mocked_run.call_args_list[0][0][0][:4], ["dig", "+short", "@1.1.1.1", "A"])
        self.assertEqual(mocked_run.call_args_list[1][0][0][:4], ["dig", "+short", "@1.1.1.1", "AAAA"])

class OpenVpnTests(unittest.TestCase):
    """Verify one-file OpenVPN validation without starting a VPN."""

    def test_hidden_tty_paste_auto_finishes_without_final_newline(self) -> None:
        """Capture a single hidden paste by idle timeout without a sentinel line."""
        master_fd, slave_fd = pty.openpty()
        slave_stream = os.fdopen(os.dup(slave_fd), "r", encoding="utf-8", newline="")
        payload = b"client\nremote vpn.example.com 1194\n<ca>\nCA\n</ca>"
        writer = threading.Thread(
            target=lambda: (time.sleep(0.05), os.write(master_fd, payload))
        )
        try:
            writer.start()
            with mock.patch("mybootstrap.openvpn.sys.stdin", slave_stream):
                captured = _read_hidden_tty_paste(idle_timeout=0.10)
            writer.join(timeout=1.0)
            self.assertFalse(writer.is_alive())
            self.assertEqual(captured, payload.decode("utf-8") + "\n")
        finally:
            slave_stream.close()
            os.close(slave_fd)
            os.close(master_fd)

    def test_profile_summary_is_secret_safe(self) -> None:
        """Expose useful metadata and normalized hash without private-key payload."""
        text = """client
remote new21.dvestezar.cz 1194
<ca>
CA-DATA
</ca>
<cert>
CERT-DATA
</cert>
<key>
VERY-SECRET-KEY-DATA
</key>
nobind
"""
        summary = "\n".join(_profile_summary_lines(text))
        self.assertIn("remote: new21.dvestezar.cz 1194", summary)
        self.assertIn("inline CA: yes", summary)
        self.assertIn("inline cert: yes", summary)
        self.assertIn("inline key: yes", summary)
        self.assertIn("first directive: client", summary)
        self.assertIn("last directive: nobind", summary)
        self.assertRegex(summary, r"sha256\(normalized\): [0-9a-f]{64}")
        self.assertNotIn("VERY-SECRET-KEY-DATA", summary)

    def test_profile_action_yes_no_quit_contract(self) -> None:
        """Map Y to use, N to retry, and Q to bypass."""
        for entered, expected in (("y", "use"), ("n", "retry"), ("q", "bypass")):
            with mock.patch("builtins.input", return_value=entered):
                self.assertEqual(_prompt_profile_action(), expected)

    def test_interface_snapshot_detects_recreated_same_name(self) -> None:
        """Treat changed ifindex as a recreated tunnel even when name is reused."""
        changed = _changed_vpn_interfaces({"tun0": 7}, {"tun0": 11})
        self.assertEqual(changed, set(["tun0"]))

    def test_interface_detection_prefers_new_openvpn_device(self) -> None:
        """Observe the interface OpenVPN created instead of asking the operator."""
        with mock.patch(
            "mybootstrap.openvpn._vpn_interface_snapshot",
            return_value={"tun0": 12, "tun9": 9},
        ):
            detected = _determine_vpn_interface(
                "openvpn-client@test.service",
                {"tun9": 9},
                "client\nremote vpn.example.com 1194\ndev tun\n",
                use_journal=False,
            )
        self.assertEqual(detected, "tun0")

    def test_interface_detection_uses_unit_journal_when_not_new(self) -> None:
        """Bind an existing tunnel to its unit using OpenVPN journal evidence."""
        with mock.patch(
            "mybootstrap.openvpn._vpn_interface_snapshot",
            return_value={"tun0": 10, "tun9": 9},
        ):
            with mock.patch("mybootstrap.openvpn._journal_vpn_interfaces", return_value=set(["tun9"])):
                detected = _determine_vpn_interface(
                    "openvpn-client@test.service",
                    {"tun0": 10, "tun9": 9},
                    "client\nremote vpn.example.com 1194\ndev tun\n",
                )
        self.assertEqual(detected, "tun9")

    def test_interface_detection_refuses_ambiguous_runtime(self) -> None:
        """Return no interface when multiple tunnels cannot be tied to the unit."""
        with mock.patch(
            "mybootstrap.openvpn._vpn_interface_snapshot",
            return_value={"tun0": 10, "tun9": 9},
        ):
            with mock.patch("mybootstrap.openvpn._journal_vpn_interfaces", return_value=set()):
                detected = _determine_vpn_interface(
                    "openvpn-client@test.service",
                    {"tun0": 10, "tun9": 9},
                    "client\nremote vpn.example.com 1194\ndev tun\n",
                )
        self.assertIsNone(detected)
    def test_active_process_waits_for_delayed_tunnel_readiness(self) -> None:
        """Wait beyond systemd active until a delayed tunnel receives an address."""
        profile_text = """client
remote vpn.example.com 1194
<ca>
CA
</ca>
<cert>
CERT
</cert>
<key>
KEY
</key>
dev tun
"""
        normalized = profile_text.strip() + "\n"
        with tempfile.TemporaryDirectory() as temporary:
            config_dir = Path(temporary)
            config_path = config_dir / "managed.conf"
            config_path.write_text(normalized, encoding="utf-8")
            state = {
                "openvpn_profile": "managed",
                "openvpn_unit": "openvpn-client@managed.service",
                "openvpn_config": str(config_path),
                "openvpn_config_sha256": _profile_sha256(normalized),
                "openvpn_status": "configured",
            }
            completed = subprocess.CompletedProcess(["systemctl"], 0, "", "")
            snapshots = [
                {},
                {},
                {},
                {},
                {},
                {"tun0": 17},
                {"tun0": 17},
                {"tun0": 17},
            ]
            snapshot_index = {"value": 0}

            def next_snapshot() -> dict:
                """Return a tunnel only after several readiness checks."""
                index = snapshot_index["value"]
                snapshot_index["value"] = index + 1
                return snapshots[min(index, len(snapshots) - 1)]

            with mock.patch("mybootstrap.openvpn.apt_install"):
                with mock.patch("mybootstrap.openvpn._layout", return_value=(config_dir, "openvpn-client@{}.service")):
                    with mock.patch("mybootstrap.openvpn.input") as mocked_input:
                        with mock.patch("mybootstrap.openvpn.run", return_value=completed) as mocked_run:
                            with mock.patch("mybootstrap.openvpn.service_active", return_value=True):
                                with mock.patch("mybootstrap.openvpn._vpn_interface_snapshot", side_effect=next_snapshot):
                                    with mock.patch(
                                        "mybootstrap.openvpn._interface_address_strings",
                                        side_effect=lambda interface: ["10.8.88.25/23"] if interface == "tun0" else [],
                                    ):
                                        with mock.patch("mybootstrap.openvpn._journal_vpn_interfaces", return_value=set()):
                                            with mock.patch("mybootstrap.openvpn.time.sleep"):
                                                with mock.patch("mybootstrap.openvpn.save_state"):
                                                    updated = configure_openvpn(state)
        mocked_input.assert_not_called()
        commands = [call_args[0][0] for call_args in mocked_run.call_args_list]
        self.assertFalse(any("start" in command or "restart" in command for command in commands))
        self.assertEqual(updated["openvpn_interface"], "tun0")
        self.assertEqual(updated["openvpn_status"], "active_verified")
    def test_matching_managed_active_profile_skips_import_and_restart(self) -> None:
        """Reuse matching active state without reimporting or restarting OpenVPN."""
        profile_text = """client
remote vpn.example.com 1194
<ca>
CA
</ca>
<cert>
CERT
</cert>
<key>
KEY
</key>
dev tun
"""
        normalized = profile_text.strip() + "\n"
        with tempfile.TemporaryDirectory() as temporary:
            config_dir = Path(temporary)
            config_path = config_dir / "managed.conf"
            config_path.write_text(normalized, encoding="utf-8")
            state = {
                "openvpn_profile": "managed",
                "openvpn_unit": "openvpn-client@managed.service",
                "openvpn_config": str(config_path),
                "openvpn_config_sha256": _profile_sha256(normalized),
                "openvpn_interface": "tun0",
                "openvpn_status": "active_verified",
            }
            completed = subprocess.CompletedProcess(["systemctl"], 0, "", "")
            with mock.patch("mybootstrap.openvpn.apt_install"):
                with mock.patch("mybootstrap.openvpn._layout", return_value=(config_dir, "openvpn-client@{}.service")):
                    with mock.patch("mybootstrap.openvpn.input") as mocked_input:
                        with mock.patch("mybootstrap.openvpn.run", return_value=completed) as mocked_run:
                            with mock.patch("mybootstrap.openvpn.service_active", return_value=True):
                                with mock.patch("mybootstrap.openvpn._vpn_interface_snapshot", return_value={"tun0": 7}):
                                    with mock.patch("mybootstrap.openvpn._interface_address_strings", return_value=["10.8.88.2/23"]):
                                        with mock.patch("mybootstrap.openvpn.save_state"):
                                            with mock.patch("mybootstrap.openvpn.read_profile_from_console") as mocked_import:
                                                updated = configure_openvpn(state)
        mocked_input.assert_not_called()
        mocked_import.assert_not_called()
        commands = [call_args[0][0] for call_args in mocked_run.call_args_list]
        self.assertFalse(any("start" in command or "restart" in command for command in commands))
        self.assertEqual(updated["openvpn_status"], "active_verified")
        self.assertEqual(updated["openvpn_interface"], "tun0")
    def test_valid_inline_client_profile(self) -> None:
        """Accept a self-contained certificate client profile."""
        text = """client
remote vpn.example.com 1194
<ca>
CA
</ca>
<cert>
CERT
</cert>
<key>
KEY
</key>
"""
        self.assertEqual(validate_onefile(text), [])

    def test_external_secret_file_is_rejected(self) -> None:
        """Reject external key references in a pasted one-file profile."""
        with self.assertRaises(ValueError):
            validate_onefile("client\nremote vpn.example.com 1194\nkey /tmp/client.key\n")

    def test_interactive_auth_user_pass_is_rejected(self) -> None:
        """Reject an unattended systemd profile that would block on credentials."""
        with self.assertRaises(ValueError):
            validate_onefile("client\nremote vpn.example.com 1194\nauth-user-pass\n")

    def test_executable_hooks_are_reported(self) -> None:
        """Return executable hooks for explicit operator approval."""
        hooks = validate_onefile("client\nremote vpn.example.com 1194\nup /root/hook.sh\n")
        self.assertEqual(hooks, ["up"])


class SambaTests(unittest.TestCase):
    """Verify VPN binding and root-share identity invariants."""

    def test_apparmor_local_rule_preserves_existing_rules(self) -> None:
        """Extend only the expected local include, idempotently and narrowly."""
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            profile = directory / "usr.sbin.smbd"
            local = directory / "local" / "usr.sbin.smbd"
            local.parent.mkdir()
            profile_text = "profile smbd {\n  #include if exists <local/usr.sbin.smbd>\n}\n"
            profile.write_text(profile_text, encoding="utf-8")
            local.write_text("# existing\n/srv/example/ r,\n", encoding="utf-8")
            with mock.patch("mybootstrap.samba.command_exists", return_value=True):
                with mock.patch("mybootstrap.samba.run") as parser:
                    _allow_split_config_apparmor(directory / "backup", profile, local)
                    _allow_split_config_apparmor(directory / "backup", profile, local)
            text = local.read_text(encoding="utf-8")
            self.assertEqual(text.count(str(SMB_ACCESS_CONF) + " r,"), 1)
            self.assertIn("/srv/example/ r,", text)
            self.assertEqual(profile.read_text(encoding="utf-8"), profile_text)
            self.assertEqual(parser.call_count, 2)
            self.assertEqual(parser.call_args[0][0], ["apparmor_parser", "-r", "-T", str(profile)])

    def test_apparmor_missing_local_include_refuses_change(self) -> None:
        """Do not edit packaged policy when its expected include is absent."""
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            profile = directory / "usr.sbin.smbd"
            profile.write_text("profile smbd { }\n", encoding="utf-8")
            local = directory / "local" / "usr.sbin.smbd"
            with mock.patch("mybootstrap.samba.command_exists", return_value=True):
                with mock.patch("mybootstrap.samba.run") as parser:
                    with self.assertRaisesRegex(RuntimeError, "lacks the expected local include"):
                        _allow_split_config_apparmor(directory / "backup", profile, local)
            self.assertFalse(local.exists())
            parser.assert_not_called()

    def test_apparmor_parser_failure_restores_local_rule_file(self) -> None:
        """Keep the original site policy if replacement cannot be loaded."""
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            profile = directory / "usr.sbin.smbd"
            profile.write_text("profile smbd {\n include <local/usr.sbin.smbd>\n}\n", encoding="utf-8")
            local = directory / "local" / "usr.sbin.smbd"
            local.parent.mkdir()
            previous = "/srv/example/ r,\n"
            local.write_text(previous, encoding="utf-8")
            with mock.patch("mybootstrap.samba.command_exists", return_value=True):
                with mock.patch("mybootstrap.samba.run", side_effect=RuntimeError("parse failure")):
                    with self.assertRaisesRegex(RuntimeError, "parse failure"):
                        _allow_split_config_apparmor(directory / "backup", profile, local)
            self.assertEqual(local.read_text(encoding="utf-8"), previous)

    def test_samba_failure_diagnostics_include_apparmor_denial(self) -> None:
        """Include recent smbd denials without unrelated kernel messages."""
        results = [
            subprocess.CompletedProcess(["systemctl"], 3, "service failed", ""),
            subprocess.CompletedProcess(["journalctl"], 0, "journal event", ""),
            subprocess.CompletedProcess(["tail"], 0, "cannot load config", ""),
            subprocess.CompletedProcess(["journalctl"], 0,
                'apparmor="DENIED" profile="smbd" name="/example.conf"\nunrelated kernel message', ""),
        ]
        with mock.patch("mybootstrap.samba.run", side_effect=results):
            details = _samba_failure_details()
        self.assertIn("cannot load config", details)
        self.assertIn('profile="smbd"', details)
        self.assertNotIn("unrelated kernel message", details)

    def test_split_samba_layout_and_ubuntu18_fallback(self) -> None:
        """Keep VPN globals in smb.conf and include a separate root share on 20+."""
        for major in (20, 22, 24, 26):
            files = render_config_files("host.example.net", "192.0.2.25/24", "192.0.2.0/24", major)
            self.assertEqual(list(files), [SMB_ACCESS_CONF, SMB_CONF])
            self.assertIn("include = " + str(SMB_ACCESS_CONF), files[SMB_CONF])
            self.assertIn("bind interfaces only = yes", files[SMB_CONF])
            self.assertNotIn("[root]", files[SMB_CONF])
            self.assertIn("[root]", files[SMB_ACCESS_CONF])
            self.assertIn("valid users = dvestezar", files[SMB_ACCESS_CONF])
            self.assertIn("force user = root", files[SMB_ACCESS_CONF])
        files = render_config_files("host.example.net", "192.0.2.25/24", "192.0.2.0/24", 18)
        self.assertEqual(list(files), [SMB_CONF])
        self.assertIn("[root]", files[SMB_CONF])

    def test_explicit_vpn_host_prefix_is_selected(self) -> None:
        """Use the host address rather than the point-to-point interface or subnet."""
        entries = [("tun0", "192.0.2.25", 24), ("tun0", "2001:db8::1", 64)]
        with mock.patch("mybootstrap.samba.interface_addresses", return_value=entries):
            self.assertEqual(str(_select_vpn_address("tun0", ipaddress.IPv4Network("192.0.2.0/24"))),
                             "192.0.2.25/24")
        with self.assertRaises(RuntimeError):
            render_config("host.example.net", "192.0.2.0/24", "192.0.2.0/24")
        with self.assertRaises(RuntimeError):
            render_config("host.example.net", "192.0.2.25/32", "192.0.2.25/32")

    def test_listener_checks_reject_loopback_only_and_wildcards(self) -> None:
        """Require the exact VPN listener and reject every unexpected address."""
        self.assertIsNone(samba_listener_problem({"127.0.0.1", "192.0.2.25"}, "192.0.2.25"))
        self.assertIsNotNone(samba_listener_problem({"127.0.0.1"}, "192.0.2.25"))
        for unwanted in ("0.0.0.0", "::", "*", "198.51.100.10"):
            self.assertIn("Unsafe", samba_listener_problem({"192.0.2.25", unwanted}, "192.0.2.25"))

    def test_listener_parser_reads_local_endpoint(self) -> None:
        """Parse real ss column layout including bracketed IPv6 endpoints."""
        output = ("LISTEN 0 50 127.0.0.1:445 0.0.0.0:* users:((\"smbd\",pid=7,fd=1))\n"
                  "LISTEN 0 50 192.0.2.25:445 0.0.0.0:*\n"
                  "LISTEN 0 50 [::1]:445 [::]:*\n"
                  "LISTEN 0 50 0.0.0.0:22 0.0.0.0:*\n")
        with mock.patch("mybootstrap.samba.run", return_value=subprocess.CompletedProcess(["ss"], 0, output, "")):
            self.assertEqual(set(_samba_listeners()), {("127.0.0.1", 445), ("192.0.2.25", 445), ("::1", 445)})

    def test_rendered_config_is_vpn_bound(self) -> None:
        """Bind only to loopback/VPN and map dvestezar to Unix root."""
        config = render_config("host.example.net", "192.0.2.25/24", "192.0.2.0/24")
        self.assertIn("bind interfaces only = yes", config)
        self.assertIn("interfaces = 127.0.0.1/8 192.0.2.25/24", config)
        self.assertIn("hosts allow = 127.0.0.0/8 ::1 192.0.2.0/24", config)
        self.assertIn("valid users = dvestezar", config)
        self.assertIn("force user = root", config)
        self.assertNotIn("valid users = root", config)
        self.assertNotIn("ntlm auth = yes", config)


class CifsTests(unittest.TestCase):
    """Verify fstab parsing and systemd VPN dependency rendering."""

    def test_entry_uses_automount_and_vpn_dependency(self) -> None:
        """Render noauto/nofail automount with exact OpenVPN Requires dependency."""
        entry = render_entry(
            "10.8.88.3",
            "home",
            "/mnt/home",
            "openvpn-client@zlkl.service",
        )
        self.assertIn("x-systemd.automount", entry)
        self.assertIn("x-systemd.mount-timeout=30s", entry)
        self.assertIn("x-systemd.requires=openvpn-client@zlkl.service", entry)
        self.assertIn("credentials=/root/.backupsmbcred", entry)


    def test_stacked_autofs_and_cifs_mount_is_recognized(self) -> None:
        """findmnt lists both autofs and its live CIFS mount on one target."""
        for output in ("autofs systemd-1\ncifs   //192.0.2.3/all\n",
                       "cifs //192.0.2.3/all\nautofs systemd-1\n"):
            completed = subprocess.CompletedProcess(["findmnt"], 0, output, "")
            with mock.patch("mybootstrap.cifs.run", return_value=completed):
                self.assertEqual(_mounted_source("/mnt/backups_all"), ("cifs", "//192.0.2.3/all"))

    def test_autofs_only_is_not_real_mount(self) -> None:
        """An idle automount must not be reported as a live CIFS filesystem."""
        completed = subprocess.CompletedProcess(["findmnt"], 0, "autofs systemd-1\n", "")
        with mock.patch("mybootstrap.cifs.run", return_value=completed):
            self.assertIsNone(_mounted_source("/mnt/home"))

    def test_existing_automount_is_not_traversed(self) -> None:
        """Do not list an idle automount during an idempotent rerun."""
        path = mock.Mock(spec=Path)
        path.is_symlink.return_value = False
        completed = subprocess.CompletedProcess(["findmnt"], 0, "autofs systemd-1\n", "")
        with mock.patch("mybootstrap.cifs.run", return_value=completed):
            _ensure_mountpoint(path)
        path.iterdir.assert_not_called()
        path.mkdir.assert_not_called()
        path.exists.assert_not_called()

    def test_ambiguous_real_mounts_are_rejected(self) -> None:
        """Never silently select a CIFS mount from conflicting real layers."""
        output = "autofs systemd-1\ncifs //192.0.2.3/all\next4 /dev/example\n"
        completed = subprocess.CompletedProcess(["findmnt"], 0, output, "")
        with mock.patch("mybootstrap.cifs.run", return_value=completed):
            with self.assertRaisesRegex(RuntimeError, "Multiple real filesystems"):
                _mounted_source("/mnt/backups_all")

    def test_findmnt_error_is_not_an_empty_mountpoint(self) -> None:
        """An unsuccessful probe must not permit destructive assumptions."""
        completed = subprocess.CompletedProcess(["findmnt"], 2, "", "probe failed")
        with mock.patch("mybootstrap.cifs.run", return_value=completed):
            with self.assertRaisesRegex(RuntimeError, "findmnt failed"):
                _mounted_source("/mnt/home")

    def test_exact_mountpoint_query_uses_findmnt_m(self) -> None:
        """Use findmnt -M so an unmounted directory is not mistaken for rootfs."""
        completed = subprocess.CompletedProcess(["findmnt"], 1, "", "")
        with mock.patch("mybootstrap.cifs.run", return_value=completed) as mocked_run:
            self.assertIsNone(_mounted_source("/mnt/home"))
        argv = mocked_run.call_args[0][0]
        self.assertIn("-M", argv)
        self.assertNotIn("-T", argv)

    def test_legacy_shutdown_script_is_typed_python36(self) -> None:
        """Keep the generated Ubuntu 18 shutdown helper typed and Python 3.6-safe."""
        source = _legacy_shutdown_script()
        tree = ast.parse(source) if sys.version_info[:2] == (3, 6) else ast.parse(source, feature_version=(3, 6))
        functions = [node for node in ast.walk(tree) if isinstance(node, ast.FunctionDef)]
        imports = [
            alias.name
            for node in ast.walk(tree)
            if isinstance(node, ast.Import)
            for alias in node.names
        ]
        self.assertIn("shutil", imports)
        self.assertTrue(functions)
        for function in functions:
            self.assertIsNotNone(ast.get_docstring(function))
            self.assertIsNotNone(function.returns)

    def test_duplicate_managed_mount_is_rejected(self) -> None:
        """Reject ambiguous duplicate fstab ownership of one managed path."""
        text = "//10.8.88.3/home /mnt/home cifs x 0 0\n//10.8.88.3/home /mnt/home cifs y 0 0\n"
        with self.assertRaises(RuntimeError):
            parse_fstab(text)


class SshTests(unittest.TestCase):
    """Verify legacy main-config rewriting remains outside Match blocks."""

    def test_rewrite_preserves_match_scope(self) -> None:
        """Disable only global directives and insert the managed block before Match."""
        original = "Port 22\nPermitRootLogin yes\nMatch User test\n  X11Forwarding no\n"
        rewritten = _rewrite_global_sshd_directives(original, 2222)
        self.assertIn("Port 2222", rewritten)
        self.assertIn("# mybootstrap disabled previous: Port 22", rewritten)
        self.assertIn("Match User test\n  X11Forwarding no", rewritten)
        self.assertLess(rewritten.index("Port 2222"), rewritten.index("Match User test"))


    def test_comment_global_directives_does_not_touch_match_scope(self) -> None:
        """Neutralize old global SSH policy while preserving per-Match directives."""
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "sshd.conf"
            backup = Path(temporary) / "backup"
            path.write_text("Port 22\nPermitRootLogin yes\nMatch User test\n  Port 2200\n", encoding="utf-8")
            _comment_global_sshd_directives(
                path,
                backup,
                set(["port", "permitrootlogin"]),
            )
            text = path.read_text(encoding="utf-8")
            self.assertIn("# mybootstrap disabled previous: Port 22", text)
            self.assertIn("# mybootstrap disabled previous: PermitRootLogin yes", text)
            self.assertIn("Match User test\n  Port 2200", text)

    def test_release_version_sort_key(self) -> None:
        """Sort semantic numeric SysApps tags rather than lexical strings."""
        self.assertGreater(_version_tuple("sys-apps-v2.25.10"), _version_tuple("sys-apps-v2.25.9"))


if __name__ == "__main__":
    unittest.main()
