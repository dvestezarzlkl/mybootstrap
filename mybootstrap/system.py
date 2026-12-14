from __future__ import print_function

import json
import os
import re
import shutil
import socket
import stat
import time
from pathlib import Path

from .common import BACKUP_ROOT, apt_install, atomic_write, backup_file, command_exists, global_addresses, list_listen_ports, package_available, prompt_bool, resolve_addresses, run, safe_mkdir, service_active, service_exists, ssh_effective_ports, ubuntu_major

ROOT = Path(__file__).resolve().parent.parent
ASSETS = ROOT / "assets"
SYSAPPS_DIR = Path("/opt/sys_apps")
SYSAPPS_REPO = "https://github.com/dvestezarzlkl/Dvestezar-Terminal-Manager-Debian-Based.git"


def apt_update_and_packages():
    run(["apt-get", "update"])
    packages = ["ca-certificates", "curl", "wget", "git", "rsync", "unzip", "zstd", "mc", "htop", "bmon", "iftop", "nethogs", "net-tools", "dnsutils", "lsof", "tree", "ufw", "locales", "chrony"]
    if package_available("iotop-c"):
        packages.append("iotop-c")
    else:
        packages.append("iotop")
    apt_install(packages)


def disable_automatic_updates(backup_dir):
    periodic = Path("/etc/apt/apt.conf.d/99-mybootstrap-no-auto-upgrades")
    backup_file(periodic, backup_dir)
    atomic_write(periodic, 'APT::Periodic::Enable "0";\nAPT::Periodic::Update-Package-Lists "0";\nAPT::Periodic::Download-Upgradeable-Packages "0";\nAPT::Periodic::AutocleanInterval "0";\nAPT::Periodic::Unattended-Upgrade "0";\n', mode=0o644)
    for unit in ("apt-daily.timer", "apt-daily-upgrade.timer", "unattended-upgrades.service"):
        if service_exists(unit):
            run(["systemctl", "disable", "--now", unit], check=False)
            run(["systemctl", "mask", unit], check=False)


def configure_locale_time():
    run(["locale-gen", "cs_CZ.UTF-8", "en_US.UTF-8"])
    run(["update-locale", "LANG=cs_CZ.UTF-8", "LANGUAGE=cs_CZ:cs"])
    run(["timedatectl", "set-timezone", "Europe/Prague"])
    if service_exists("systemd-timesyncd.service") and service_active("systemd-timesyncd.service"):
        run(["systemctl", "disable", "--now", "systemd-timesyncd.service"], check=False)
    if service_exists("chrony.service"):
        run(["systemctl", "enable", "--now", "chrony.service"])
    deadline = time.time() + 20
    synced = False
    while time.time() < deadline:
        proc = run(["timedatectl", "show", "-p", "NTPSynchronized", "--value"], check=False)
        if proc.stdout.strip().lower() == "yes":
            synced = True
            break
        time.sleep(1)
    print("NTP synchronized: {}".format("yes" if synced else "not yet"))
    if command_exists("chronyc"):
        proc = run(["chronyc", "tracking"], check=False)
        if proc.returncode == 0:
            for line in proc.stdout.splitlines():
                if line.startswith(("Reference ID", "Stratum", "Leap status")):
                    print("  " + line)


def configure_hostname(fqdn, backup_dir):
    run(["hostnamectl", "set-hostname", fqdn])
    hosts = Path("/etc/hosts")
    backup_file(hosts, backup_dir)
    text = hosts.read_text() if hosts.exists() else ""
    short = fqdn.split(".", 1)[0]
    lines = []
    replaced = False
    for raw in text.splitlines():
        if raw.strip().startswith("127.0.1.1"):
            if not replaced:
                lines.append("127.0.1.1\t{} {}".format(fqdn, short))
                replaced = True
            continue
        lines.append(raw)
    if not replaced:
        lines.append("127.0.1.1\t{} {}".format(fqdn, short))
    atomic_write(hosts, "\n".join(lines).rstrip() + "\n", mode=0o644)
    dns = resolve_addresses(fqdn)
    local = global_addresses()
    print("DNS addresses for {}: {}".format(fqdn, ", ".join(sorted(dns)) if dns else "none"))
    print("Global local addresses: {}".format(", ".join(sorted(local)) if local else "none"))
    if dns and local and not (dns & local):
        print("WARNING: DNS A/AAAA does not currently match a global address on this server.")


def configure_root_shell():
    import pwd
    info = pwd.getpwnam("root")
    if info.pw_shell != "/bin/bash":
        run(["chsh", "-s", "/bin/bash", "root"])


def maybe_enable_contabo_ipv6(state):
    if not command_exists("enable_ipv6"):
        return state
    have_v6 = any(":" in addr for addr in global_addresses())
    if have_v6:
        print("Global IPv6 already present; Contabo enable_ipv6 not needed.")
        return state
    if prompt_bool("Contabo enable_ipv6 command detected. Run it?", default=True):
        run(["enable_ipv6"])
        state["contabo_ipv6_requested"] = True
        state["reboot_required"] = True
    return state


def install_mc_assets(backup_dir):
    target = Path("/root/.config/mc")
    target.mkdir(parents=True, exist_ok=True)
    for name in ("menu", "panels.ini"):
        src = ASETS / "mc" / name
        dst = target / name
        backup_file(dst, backup_dir)
        atomic_write(dst, src.read_text(), mode=0o600)


def install_motd(backup_dir):
    target = Path("/etc/update-motd.d/95-mybootstrap")
    backup_file(target, backup_dir)
    atomic_write(target, (ASSETS / "motd" / "95-mybootstrap").read_text(), mode=0o755)
    default_news = Path("/etc/default/motd-news")
    if default_news.exists():
        backup_file(default_news, backup_dir)
        text = default_news.read_text()
        text = re.sub(r"(?m)^ENABLED=.*$", "ENABLED=0", text)
        if "ENABLED=" not in text:
            text += "\nENABLED=0\n"
        atomic_write(default_news, text, mode=0o644)
    for name in ("10-help-text", "50-motd-news", "91-release-upgrade", "91-contract-ua-esm-status", "92-unattended-upgrades"):
        p = Path("/etc/update-motd.d") / name
        if p.exists():
            backup_file(p, backup_dir)
            os.chmod(str(p), stat.S_IMODE(p.stat().st_mode) & ~0o111)


def install_sysapps():
    if SYSAPPS_DIR.exists():
        if not (SYSAPPS_DIR / ".git").exists() or not (SYSAPPS_DIR / "setup.sh").exists():
            raise RuntimeError("{} exists but is not a valid SysApps checkout; review it manually".format(SYSAPPS_DIR))
        print("Existing SysApps checkout preserved: {}".format(SYSAPPS_DIRJJBˆYˆ›Ý]
‹Ý\Ü‹ÛØØ[Øš[‹ÜÞ\×Ø\ÈŠKš\×ÜÞ[[[šÊ
N‚ˆš[
”Þ\Ð\È][˜Ú\ˆZ\ÜÚ[™ÎÈ[›š[™È^\Ý[™ÈÙ]\K[›Ë\[ˆÈ™\Z\ˆ]ˆŠBˆ[ŠÈ˜˜\Ú‹ÝŠÖTÐT×ÑTˆÈœÙ]\œÚŠK‹K[›Ë\[ˆ—K[Y[Ý]NL
Bˆ™]\›‚ˆ[ŠÈ™Ú]‹˜ÛÛ™H‹‹K[›Ë\™XÝ\œÙK\ÝX›[Ù[\È‹ÖTÐT×Ô‘TËÝŠÖTÐT×ÑTŠWJBˆYÜÈH[ŠÈ™Ú]‹‹PÈ‹ÝŠÖTÐT×ÑTŠKYÈ‹‹K[\Ý‹œÞ\ËX\Ë]Šˆ‹‹K\ÛÜK]Žœ™Y›˜[YH—JKœÝÝ]œÜ][™\Ê
BˆYˆ›ÝYÜÎ‚ˆ˜Z\ÙH[[YQ\œ›ÜŠ“›ÈÞ\Ð\È™[X\ÙHYÈ›Ý[™ŠBˆYÈHYÜÖÌKœÝš\

Bˆ[ŠÈ™Ú]‹‹PÈ‹ÝŠÖTÐT×ÑTŠK˜ÚXÚÛÝ]‹‹KY]XÚ‹Y×JBˆ™[X\ÙWÙš[HHÖTÐT×ÑTˆÈœ™[X\ÙKšœÛÛˆ‚ˆYˆ›Ý™[X\ÙWÙš[K™^\ÝÊ
N‚ˆ˜Z\ÙH[[YQ\œ›ÜŠ”Þ\Ð\È™[X\ÙHYÈ\È›È™[X\ÙKšœÛÛˆŠBˆ™[X\ÙWÝ™\œÚ[ÛˆHœÛÛ‹›ØYÊ™[X\ÙWÙš[Kœ™XYÝ^

JK™Ù]
™\œÚ[ÛˆŠBˆYˆYÈOHœÞ\ËX\Ë]žßH‹™›Ü›X]
™[X\ÙWÝ™\œÚ[ÛŠN‚ˆ˜Z\ÙH[[YQ\œ›ÜŠ”Þ\Ð\ÈYËÜ™[X\ÙKšœÛÛˆZ\ÛX]ÚˆßHœÈßH‹™›Ü›X]
YË™[X\ÙWÝ™\œÚ[ÛŠJBˆš[
’[œÝ[[™ÈÞ\Ð\ÈÝX›H™[X\ÙHßH‹™›Ü›X]
YÊJBˆ[ŠÈ˜˜\Ú‹ÝŠÖTÐT×ÑTˆÈœÙ]\œÚŠK‹K[›Ë\[ˆ—K[Y[Ý]NL
BˆYˆ›Ý]
‹Ý\Ü‹ÛØØ[Øš[‹ÜÞ\×Ø\ÈŠKš\×ÜÞ[[[šÊ
N‚ˆ˜Z\ÙH[[YQ\œ›ÜŠ”Þ\Ð\ÈÙ]\Y›ÝÜ™X]HÝ\Ü‹ÛØØ[Øš[‹ÜÞ\×Ø\ÈÞ[[[šÈŠB‚‚™YˆÜÜÚÚ[˜ÛYWØXÝ]™J^
N‚ˆ›Üˆ˜]È[ˆ^œÜ][™\Ê
N‚ˆ[™HH˜]ËœÝš\

BˆYˆ›Ý[™HÜˆ[™KœÝ\ÝÚ]
ˆÈŠN‚ˆÛÛ[YBˆYˆ[™K›ÝÙ\Š
KœÝ\ÝÚ]
›X]ÚŠN‚ˆœ™XZÂˆYˆ[™K›ÝÙ\Š
KœÝ\ÝÚ]
š[˜ÛYHŠH[™œÜÚØÛÛ™šYË™ˆ[ˆ[™N‚ˆ™]\›ˆYBˆ™]\›ˆ˜[ÙB‚‚™YˆÛÛ™šYÝ\™WÜ›ÛÝÚÙ^J˜XÚÝ\Ù\ŠN‚ˆÜÚÙ\ˆH]
‹Ü›ÛÝËœÜÚŠBˆÜÚÙ\‹›ZÙ\Š\™[ÏUYK^\ÝÛÚÏUYJBˆÜË˜Ú[Ù
ÝŠÜÚÙ\ŠKÍÌ
Bˆ\™Ù]HÜÚÙ\ˆÈ˜]]Üš^™YÚÙ^\È‚ˆ˜XÚÝ\Ùš[J\™Ù]˜XÚÝ\Ù\ŠBˆÙ^HH
TÔÑUÈÈœÜÚˆÈœ›ÛÝØ]]Üš^™YÚÙ^KœXˆŠKœ™XYÝ^

KœÝš\

Bˆ^\Ý[™ÈH\™Ù]œ™XYÝ^

KœÜ][™\Ê
HYˆ\™Ù]™^\ÝÊ
H[ÙH×BˆÙ^WØ›ÙHHˆ‹š›Ú[ŠÙ^KœÜ]

VÎŒ—JBˆYˆ›Ý[žJˆ‹š›Ú[Š[™KœÜ]

VÎŒ—JHOHÙ^WØ›ÙH›Üˆ[™H[ˆ^\Ý[™ÈYˆ[™KœÝš\

H[™›Ý[™K›Ýš\

KœÝ\ÝÚ]
ˆÈŠJN‚ˆ^\Ý[™Ë˜\[™
Ù^JBˆ]ÛZX×ÝÜš]J\™Ù]—ˆ‹š›Ú[Š^\Ý[™ÊKœœÝš\

H
È—ˆ‹[ÙOLÍŒ
Bˆ[ÙN‚ˆÜË˜Ú[Ù
ÝŠ\™Ù]
KÍŒ
B‚‚™YˆØÛÛ[Y[ÙÛØ˜[ÜÜÊ]˜XÚÝ\Ù\ŠN‚ˆ]H]
]
BˆYˆ›Ý]™^\ÝÊ
HÜˆ]›˜[YHOHŒ[^X›ÛÝÝ˜\˜ÛÛ™ˆŽ‚ˆ™]\›‚ˆ^H]œ™XYÝ^

Bˆ[™\ÈH×BˆÚ[™ÙYH˜[ÙBˆÛØ˜[ÜØÛÜHHYBˆ›Üˆ˜]È[ˆ^œÜ][™\Ê
N‚ˆÝš\YH˜]ËœÝš\

BˆYˆÛØ˜[ÜØÛÜH[™Ýš\Y[™›ÝÝš\YœÝ\ÝÚ]
ˆÈŠH[™Ýš\Y›ÝÙ\Š
KœÝ\ÝÚ]
›X]ÚŠN‚ˆÛØ˜[ÜØÛÜHH˜[ÙBˆYˆÛØ˜[ÜØÛÜH[™™K›X]Ú
ˆ——Ê”ÜÊ×
È‹˜]Ë™K’JN‚ˆ[™\Ë˜\[™
ˆÈ^X›ÛÝÝ˜\\ØX›Y™]š[Ý\Îˆˆ
È˜]ÊBˆÚ[™ÙYHYBˆ[ÙN‚ˆ[™\Ë˜\[™
˜]ÊBˆYˆÚ[™ÙY‚ˆ˜XÚÝ\Ùš[J]˜XÚÝ\Ù\ŠBˆ]ÛZX×ÝÜš]J]—ˆ‹š›Ú[Š[™\ÊKœœÝš\

H
È—ˆ‹[ÙO\Ý]”×ÒSSÑJ]œÝ]

KœÝÛ[ÙJJB‚‚™YˆÛÛ™šYÝ\™WÜÜÚÜÜ
Ü˜XÚÝ\Ù\ŠN‚ˆXZ[ˆH]
‹Ù]ËÜÜÚÜÜÚØÛÛ™šYÈŠBˆYˆ›ÝXZ[‹™^\ÝÊ
N‚ˆ˜Z\ÙH[[YQ\œ›ÜŠ“Z\ÜÚ[™ÈÙ]ËÜÜÚÜÜÚØÛÛ™šYÈŠBˆÝ\œ™[HÜÚÙY™™XÝ]™WÜÜÊ
Bˆ^HXZ[‹œ™XYÝ^

Bˆ[˜ÛYHHÜÜÚÚ[˜ÛYWØXÝ]™J^
BˆYˆÙ]
Ý\œ™[
HOHÙ]
ÜÜJN‚ˆØÛÛ[Y[ÙÛØ˜[ÜÜÊXZ[‹˜XÚÝ\Ù\ŠBˆYˆ[˜ÛYN‚ˆ›ÜˆÝ\ˆ[ˆÛÜY
]
‹Ù]ËÜÜÚÜÜÚØÛÛ™šYË™ŠK™ÛØŠŠ‹˜ÛÛ™ˆŠJN‚ˆØÛÛ[Y[ÙÛØ˜[ÜÜÊÝ\‹˜XÚÝ\Ù\ŠBˆYˆ[˜ÛYN‚ˆ›ÜH]
‹Ù]ËÜÜÚÜÜÚØÛÛ™šYË™Ì[^X›ÛÝÝ˜\˜ÛÛ™ˆŠBˆ˜XÚÝ\Ùš[J›Ü˜XÚÝ\Ù\ŠBˆ]ÛZX×ÝÜš]J›ÜˆÈX[˜YÙYžH^X›ÛÝÝ˜\”ÜßW”\›Z]›ÛÝÙÚ[ˆ›ÚXš]\\ÜÝÛÜ™”XšÙ^P]][XØ][ÛˆY\×ˆ‹™›Ü›X]
Ü
K[ÙOLÍ
Bˆ[ÙN‚ˆ˜XÚÝ\Ùš[JXZ[‹˜XÚÝ\Ù\ŠBˆ^HXZ[‹œ™XYÝ^

Bˆ[™\ÈH×Bˆ[œÙ\YH˜[ÙBˆ[—ÙÛØ˜[HYBˆ›Üˆ˜]È[ˆ^œÜ][™\Ê
N‚ˆÝš\YH˜]ËœÝš\

BˆYˆ[—ÙÛØ˜[[™Ýš\Y[™›ÝÝš\YœÝ\ÝÚ]
ˆÈŠH[™Ýš\Y›ÝÙ\Š
KœÝ\ÝÚ]
›X]ÚŠN‚ˆYˆ›Ý[œÙ\Y‚ˆ[™\Ë™^[™
Èˆ‹ˆÈ‘QÒSˆ^X›ÛÝÝ˜\ÔÒ‹”ÜßH‹™›Ü›X]
Ü
K”\›Z]›ÛÝÙÚ[ˆ›ÚXš]\\ÜÝÛÜ™‹”XšÙ^P]][XØ][ÛˆY\È‹ˆÈS‘^X›ÛÝÝ˜\ÔÒ‹ˆ—JBˆ[œÙ\YHYBˆ[—ÙÛØ˜[H˜[ÙBˆYˆ[—ÙÛØ˜[[™™K›X]Ú
ˆ——ÊŠÜ\›Z]›ÛÝÙÚ[ŸXšÙ^P]][XØ][ÛŠWˆ‹˜]Ë™K’JN‚ˆ[™\Ë˜\[™
ˆÈ^X›ÛÝÝ˜\\ØX›Y™]š[Ý\Îˆˆ
È˜]ÊBˆ[ÙN‚ˆ[™\Ë˜\[™
˜]ÊBˆYˆ›Ý[œÙ\Y‚ˆ[™\Ë™^[™
Èˆ‹ˆÈ‘QÒSˆ^X›ÛÝÝ˜\ÔÒ‹”ÜßH‹™›Ü›X]
Ü
K”\›Z]›ÛÝÙÚ[ˆ›ÚXš]\\ÜÝÛÜ™‹”XšÙ^P]][XØ][ÛˆY\È‹ˆÈS‘^X›ÛÝÝ˜\ÔÒ—JBˆ]ÛZX×ÝÜš]JXZ[‹—ˆ‹š›Ú[Š[™\ÊKœœÝš\

H
È—ˆ‹[ÙOLÍ
Bˆ[ŠÈœÜÚ‹‹]—JBˆY™™XÝ]™HHÜÚÙY™™XÝ]™WÜÜÊ
BˆYˆY™™XÝ]™H[™Ù]
Y™™XÝ]™JHOHÙ]
ÜÜJN‚ˆ˜Z\ÙH[[YQ\œ›ÜŠœÜÚY™™XÝ]™HÜÈ\™H›Ý^Û\Ú]™NˆßH‹™›Ü›X]
Y™™XÝ]™JJB‚‚™YˆÛÛ™šYÝ\™WÝYÊÜÝ]JN‚ˆYˆ›ÝÛÛ[X[™Ù^\ÝÊYÈŠN‚ˆ˜Z\ÙH[[YQ\œ›ÜŠYÈ›Ý[œÝ[YŠBˆ™Y›Ü™HH[ŠÈYÈ‹œÝ]\È‹™\˜›ÜÙH—KÚXÚÏQ˜[ÙJKœÝÝ]ˆXÝ]™HH”Ý]\ÎˆXÝ]™Hˆ[ˆ™Y›Ü™BˆYˆXÝ]™H[™‘Y˜][ˆ[ÝÈ
[˜ÛÛZ[™ÊHˆ[ˆ™Y›Ü™N‚ˆ˜Z\ÙH[[YQ\œ›ÜŠ‘^\Ý[™ÈXÝ]™HQ•È\ÈY˜][[˜ÛÛZ[™ÈSÕÎÈ™]šY]È]X[X[H™Y›Ü™H›ÛÝÝ˜\ŠBˆ›Üˆ˜]È[ˆ™Y›Ü™KœÜ][™\Ê
N‚ˆYˆHˆ[ˆ˜]È[™SÕÈˆ[ˆ˜]È[™Ý]K™Ù]
œØ[X˜WÜ›ÛÝÜÚ\™HŠN‚ˆYˆÝ]K™Ù]
œØ[X˜WÝœ—Ú[\™˜XÙH‹ˆŠH›Ý[ˆ˜]È[™Ý]K™Ù]
œØ[X˜WÝœ—Û™]ÛÜšÈ‹ˆŠH›Ý[ˆ˜]Î‚ˆ˜Z\ÙH[[YQ\œ›ÜŠ‘^\Ý[™Èœ›ØYÓP‹ÍHQ•ÈÉÕ±”‘•Ñ•Ñ•ìÉ•Ù¥•Ü¥Ðµ…¹Õ…±±ä‰•™½É”‰½½ÑÍÑÉ…Àˆ¤(€€€¥˜¹½Ð…Ñ¥Ù”è(€€€€€€€ÉÕ¸¡l‰Õ™Üˆ°€‰‘•™…Õ±Ðˆ°€‰‘•¹äˆ°€‰¥¹½µ¥¹œ‰t¤(€€€€€€€ÉÕ¸¡l‰Õ™Üˆ°€‰‘•™…Õ±Ðˆ°€‰…±±½Üˆ°€‰½ÕÑ½¥¹œ‰t¤(€€€ÉÕ¸¡l‰Õ™Üˆ°€‰…±±½Üˆ°€‰íô½ÑÀˆ¹™½Éµ…Ð¡Á½ÉÐ¤°€‰½µµ•¹Ðˆ°€‰µå‰½½ÑÍÑÉ…ÀMM ‰t¤(€€€¥˜ÍÑ…Ñ”¹•Ð ‰Í…µ‰…}É½½Ñ}Í¡…É”ˆ¤è(€€€€€€€¥™…”€ôÍÑ…Ñ•l‰Í…µ‰…}ÙÁ¹}¥¹Ñ•É™…”‰t(€€€€€€€¹•ÑÝ½É¬€ôÍÑ…Ñ•l‰Í…µ‰…}ÙÁ¹}¹•ÑÝ½É¬‰t(€€€€€€€ÉÕ¸¡l‰Õ™Üˆ°€‰…±±½Üˆ°€‰¥¸ˆ°€‰½¸ˆ°¥™…”°€‰™É½´ˆ°¹•ÑÝ½É¬°€‰Ñ¼ˆ°€‰…¹äˆ°€‰Á½ÉÐˆ°€ˆÐÐÔˆ°€‰ÁÉ½Ñ¼ˆ°€‰ÑÀˆ°€‰½µµ•¹Ðˆ°€‰µå‰½½ÑÍÑÉ…ÀM…µ‰„YA8‰t¤(€€€¥˜¹½Ð…Ñ¥Ù”è(€€€€€€€ÉÕ¸¡l‰Õ™Üˆ°€ˆ´µ™½É”ˆ°€‰•¹…‰±”‰t¤(€€€¹Õµ‰•É•€ôÉÕ¸¡l‰Õ™Üˆ°€‰ÍÑ…ÑÕÌˆ°€‰¹Õµ‰•É•‰t°¡•¬õ…±Í”¤¹ÍÑ‘½ÕÐ(€€€É•µ½Ù”€ômt(€€€™½ÈÉ…Ü¥¸¹Õµ‰•É•¹ÍÁ±¥Ñ±¥¹•Ì ¤è(€€€€€€€µ…Ñ €ôÉ”¹µ…Ñ ¡È‰yqqÌ©qql¡q±¬¥qqtˆ°É…Ü¹ÍÑÉ¥À ¤¤(€€€€€€€¥˜¹½Ðµ…Ñ è(€€€€€€€€€€€½¹Ñ¥¹Õ”(€€€€€€€¥˜É”¹Í•…É ¡Èˆ¡yñqÌ¤ ÈÈ½ÑÁðÈÈ¤¡qÍð¤ˆ°É…Ü¤½È€‰=Á•¹MM ˆ¥¸É…Üè(€€€€€€€€€€€É•µ½Ù”¹…ÁÁ•¹¡¥¹Ð¡µ…Ñ ¹É½ÕÀ Ä¤¤¤(€€€™½È¹Õµ‰•È¥¸Í½ÉÑ•¡Í•Ð¡É•µ½Ù”¤°É•Ù•ÉÍ”õQÉÕ”¤è(€€€€€€€ÉÕ¸¡l‰Õ™Üˆ°€ˆ´µ™½É”ˆ°€‰‘•±•Ñ”ˆ°ÍÑÈ¡¹Õµ‰•È¥t°¡•¬õ…±Í”¤(€€€ÍÑ…ÑÕÌ€ôÉÕ¸¡l‰Õ™Üˆ°€‰ÍÑ…ÑÕÌˆ°€‰Ù•É‰½Í”‰t¤¹ÍÑ‘½ÕÐ(€€€¥˜€‰íô½ÑÀˆ¹™½Éµ…Ð¡Á½ÉÐ¤¹½Ð¥¸ÍÑ…ÑÕÌ…¹ÍÑÈ¡Á½ÉÐ¤¹½Ð¥¸ÍÑ…ÑÕÌè(€€€€€€€É…¥Í”IÕ¹Ñ¥µ•ÉÉ½È ‰U\ˆÝ]\ÈÙ\È›ÝÚÝÈÔÒÜßH‹™›Ü›X]
Ü
JBˆš[
Ý]\ÊB‚‚™Yˆš[˜[ÜÜÚØ[™Ùš\™]Ø[
ÜÝ]K˜XÚÝ\Ù\ŠN‚ˆÛÛ™šYÝ\™WÜ›ÛÝÚÙ^J˜XÚÝ\Ù\ŠBˆÛÛ™šYÝ\™WÜÜÚÜÜ
Ü˜XÚÝ\Ù\ŠBˆÛÛ™šYÝ\™WÝYÊÜÝ]JBˆÝ]VÈœÜÚÜÜ—HHÜˆÝ]VÈœ›ÛÝÚÙ^WÚ[œÝ[Y—HHYBˆÝ]VÈœ™X›ÛÝÜ™\]Z\™Y—HHYBˆš[
”ÔÒÛÛ™šYÝ\˜][Ûˆ\ÈÝYÙY[™˜[Y]Yˆ]\È›Ý™Y[ˆ™\Ý\YÈ™X›ÛÝÚ[XÝ]˜]HHš[˜[\Ý[™\‹ÜÛØÚÙ]Ý]KˆŠBˆ™]\›ˆÝ]B‚‚™YˆÜ™X]WØ˜XÚÝ\Ù\Š
N‚ˆÝ[\H[YKœÝ™[YJ‰VI[IYIR	SITÈŠBˆ]HPÒÕTÔ“ÓÕÈÝ[\ˆ]›ZÙ\Š\™[ÏUYK^\ÝÛÚÏUYJBˆÜË˜Ú[Ù
ÝŠ]
KÍÌ
Bˆ™]\›ˆ]