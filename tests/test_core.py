import base64
import unittest

from mybootstrap.cifs import parse_fstab, render_entry
from mybootstrap.common import validate_fqdn, validate_port, validate_profile_name
from mybootstrap.openvpn import validate_onefile
from mybootstrap.samba import render_config
from mybootstrap.system import _comment_global_ports


class ValidationTests(unittest.TestCase):
    def test_fqdn_requires_subdomain(self):
        self.assertEqual(validate_fqdn("host.example.com"), "host.example.com")
        with self.assertRaises(ValueError):
            validate_fqdn("example.com")
        with self.assertRaises(ValueError):
            validate_fqdn("bad_name.example.com")

    def test_ssh_port(self):
        self.assertEqual(validate_port("2222"), 2222)
        for value in ("22", "1000", "70000"):
            with self.assertRaises(ValueError):
                validate_port(value)

    def test_profile_name(self):
        self.assertEqual(validate_profile_name("zlkl-main"), "zlkl-main")
        with self.assertRaises(ValueError):
            validate_profile_name("../bad")

    def test_onefile_profile(self):
        text = "client\nremote vpn.example.com 1194\n<ca>\nCA\n</ca>\n<cert>\nCERT\n</cert>\n<key>\nKEY\n</key>\n"
        self.assertEqual(validate_onefile(text), [])
        with self.assertRaises(ValueError):
            validate_onefile("client\nremote vpn.example.com\nca /tmp/ca.crt\n")
        with self.assertRaises(ValueError):
            validate_onefile("client\nremote vpn.example.com\nauth-user-pass\n")


    def test_samba_is_vpn_bound(self):
        conf = render_config("host.example.com", "tun0", "10.8.88.0/23", "dvestezar")
        self.assertIn("bind interfaces only = yes", conf)
        self.assertIn("interfaces = lo tun0 10.8.88.0/23", conf)
        self.assertIn("hosts deny = ALL", conf)
        self.assertIn("valid users = dvestezar", conf)
        self.assertNotIn("valid users = root", conf)
        self.assertIn("force user = root", conf)

    def test_comment_global_ssh_port_preserves_match_scope(self):
        import tempfile
        from pathlib import Path
        with tempfile.TemporaryDirectory() as td:
            cfg = Path(td) / "sshd_config"
            backup = Path(td) / "backup"
            cfg.write_text("Port 22\nPermitRootLogin yes\nMatch User test\n  Port 2200\n")
            _comment_global_ports(cfg, backup)
            text = cfg.read_text()
            self.assertIn("# mybootstrap disabled previous: Port 22", text)
            self.assertIn("  Port 2200", text)

    def test_fstab_parser_and_entry(self):
        text = "//10.8.88.3/all /mnt/backups_all cifs credentials=/root/.backupsmbcred 0 0\n"
        rows = parse_fstab(text)
        self.assertEqual(rows["/mnt/backups_all"][0], "//10.8.88.3/all")
        entry = render_entry("10.8.88.3", "home", "/mnt/home", "openvpn-client@zlkl.service")
        self.assertIn("x-systemd.requires=openvpn-client@zlkl.service", entry)
        self.assertIn("x-systemd.automount", entry)


if __name__ == "__main__":
    unittest.main()
