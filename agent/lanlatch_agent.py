#!/usr/bin/env python3
"""
LanLatch™ Local Agent — Free, Zero-Dependency Network Intrusion Detector & Firewall Blocker
Includes:
  - Live Threat Blacklist matching (IP + CIDR subnets from agent/blacklist.txt)
  - Automatic background community threat-feed sync (Blocklist.de + Spamhaus DROP)
  - Timed auto-unblock (--ban-hours 24 default, 0 = permanent)
  - Local Process / App identification on alerts
  - White-Hat Active Defense:
      * Optional Decoy Honeypot Trap (--honeypot-ports 2323,2222)
      * Local Open-Port Exposure Self-Audit (/api/audit)
      * Automated ISP Abuse Report Generator (/api/abuse-report)
  - Native OS firewall blocking (Windows netsh, macOS pfctl, Linux ufw/iptables)
Copyright (c) 2026 Jose Santiago. All Rights Reserved. Use Only — Selling, Modifying, or Redistributing Prohibited. See LICENSE.
"""

import argparse
import collections
import ipaddress
import json
import platform
import re
import shutil
import socket
import subprocess
import sys
import threading
import time
import urllib.request
import webbrowser
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

SENSITIVE_PORTS = {21, 22, 23, 25, 135, 139, 445, 1433, 3306, 3389, 4444, 5900}
SPYWARE_C2_PORTS = {1337, 4444, 5555, 6667, 31337}
PROTECTED_DOMAINS = {
    "localhost", "plex.tv", "app.plex.tv", "plex.direct", "getchannels.com",
    "github.com", "google.com", "googleapis.com", "gstatic.com",
    "googleusercontent.com", "cloudflare.com", "microsoft.com", "apple.com",
}
DOMAIN_THREAT_FEEDS = [
    ("URLHaus Malware/Phishing", "https://urlhaus.abuse.ch/downloads/hostfile/"),
    ("StevenBlack Spyware/Malware", "https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts"),
]
EVERYDAY_SAFE_PORTS = {53, 80, 123, 443}
PLEX_SAFE_PORTS = {1900, 5353, 8324, 32400, 32410, 32412, 32413, 32414, 32469}
CHANNELS_DVR_SAFE_PORTS = {5004, 5353, 8089, 65001}
DEFAULT_ALLOWED_PORTS = EVERYDAY_SAFE_PORTS | PLEX_SAFE_PORTS | CHANNELS_DVR_SAFE_PORTS
RISKY_EXPOSED_PORTS = {
    21: ("FTP (Unencrypted)", "Disable FTP or switch to SFTP."),
    23: ("Telnet (Unencrypted)", "Disable Telnet immediately; use SSH instead."),
    135: ("Windows RPC", "Block port 135 from public/untrusted networks."),
    139: ("NetBIOS", "Restrict NetBIOS to private LAN only."),
    445: ("SMB File Sharing", "Never expose SMB (445) to the internet."),
    3389: ("Remote Desktop (RDP)", "Restrict RDP behind a VPN or disable if unused."),
    5900: ("VNC Remote Screen", "Bind VNC to 127.0.0.1 and tunnel over SSH/VPN."),
}
DEFAULT_WHITELIST = {"127.0.0.1", "::1", "1.1.1.1", "8.8.8.8", "8.8.4.4", "9.9.9.9"}
COMMUNITY_FEEDS = [
    ("Blocklist.de All Attackers", "https://lists.blocklist.de/lists/all.txt"),
    ("Spamhaus DROP", "https://www.spamhaus.org/drop/drop.txt"),
]


def resource_base_dir() -> Path:
    if getattr(sys, "frozen", False) and hasattr(sys, "_MEIPASS"):
        return Path(sys._MEIPASS)
    return Path(__file__).resolve().parent.parent


def is_valid_ip(ip_str: str) -> bool:
    try:
        ipaddress.ip_address(ip_str)
        return True
    except ValueError:
        return False


def get_local_ips() -> set:
    ips = set(DEFAULT_WHITELIST)
    try:
        hostname = socket.gethostname()
        for info in socket.getaddrinfo(hostname, None):
            ips.add(info[4][0])
    except Exception:
        pass
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("8.8.8.8", 80))
        local_ip = s.getsockname()[0]
        ips.add(local_ip)
        parts = local_ip.split(".")
        if len(parts) == 4:
            ips.add(f"{parts[0]}.{parts[1]}.{parts[2]}.1")
        s.close()
    except Exception:
        pass
    return ips


def sync_community_blacklist(blacklist_path: Path, whitelist: set) -> int:
    entries = set()
    if blacklist_path.exists():
        for line in blacklist_path.read_text(encoding="utf-8", errors="ignore").splitlines():
            token = line.split("#")[0].split(";")[0].strip()
            if token:
                entries.add(token)

    added = 0
    for name, url in COMMUNITY_FEEDS:
        try:
            req = urllib.request.Request(url, headers={"User-Agent": "LanLatch/1.0"})
            with urllib.request.urlopen(req, timeout=15) as resp:
                text = resp.read().decode("utf-8", errors="ignore")
            for line in text.splitlines():
                token = line.split("#")[0].split(";")[0].strip()
                if not token or token in whitelist:
                    continue
                try:
                    ipaddress.ip_network(token, strict=False)
                except ValueError:
                    continue
                if token not in entries:
                    entries.add(token)
                    added += 1
            print(f"  Synced {name}")
        except Exception as exc:
            print(f"  Skipped {name} ({exc})")

    blacklist_path.parent.mkdir(parents=True, exist_ok=True)
    header = [
        "# LanLatch Threat Blacklist (IPv4/CIDR — one entry per line)",
        f"# Last synced: {datetime.now().isoformat(timespec='seconds')}",
    ]
    blacklist_path.write_text("\n".join(header + sorted(entries)) + "\n", encoding="utf-8")
    return added


class DomainShieldManager:
    """Blocks phishing & spyware domains via a safely isolated section in the OS hosts file."""

    START_MARK = "# === LANLATCH ANTI-PHISHING & SPYWARE SHIELD START ==="
    END_MARK = "# === LANLATCH ANTI-PHISHING & SPYWARE SHIELD END ==="

    def __init__(self, blocklist_path: Path, dry_run: bool = False):
        self.blocklist_path = blocklist_path
        self.dry_run = dry_run
        self.hosts_path = (
            Path(r"C:\Windows\System32\drivers\etc\hosts")
            if platform.system().lower() == "windows"
            else Path("/etc/hosts")
        )

    def sync_feeds(self, max_domains: int = 15000) -> int:
        domains = set()
        for name, url in DOMAIN_THREAT_FEEDS:
            try:
                req = urllib.request.Request(url, headers={"User-Agent": "LanLatch/1.0"})
                with urllib.request.urlopen(req, timeout=15) as resp:
                    text = resp.read().decode("utf-8", errors="ignore")
                for line in text.splitlines():
                    line = line.split("#")[0].strip()
                    if not line:
                        continue
                    parts = line.split()
                    dom = parts[-1].lower() if len(parts) >= 2 and parts[0] in ("0.0.0.0", "127.0.0.1") else parts[0].lower()
                    if "." in dom and dom not in PROTECTED_DOMAINS and not any(dom.endswith("." + p) for p in PROTECTED_DOMAINS):
                        domains.add(dom)
                        if len(domains) >= max_domains:
                            break
                print(f"  Synced {name}")
            except Exception as exc:
                print(f"  Skipped {name} ({exc})")
        self.blocklist_path.parent.mkdir(parents=True, exist_ok=True)
        self.blocklist_path.write_text("\n".join(sorted(domains)) + "\n", encoding="utf-8")
        return len(domains)

    def _strip_section(self, text: str) -> str:
        pattern = re.compile(rf"\n?{re.escape(self.START_MARK)}.*?{re.escape(self.END_MARK)}\n?", re.DOTALL)
        return re.sub(pattern, "\n", text).rstrip() + "\n"

    def apply_to_hosts(self) -> tuple[bool, str]:
        if not self.blocklist_path.exists():
            return False, "No domain_blocklist.txt found; run --sync-domains first."
        domains = [
            d.strip().lower() for d in self.blocklist_path.read_text(encoding="utf-8", errors="ignore").splitlines()
            if d.strip() and not d.strip().startswith("#")
            and d.strip().lower() not in PROTECTED_DOMAINS
            and not any(d.strip().lower().endswith("." + p) for p in PROTECTED_DOMAINS)
        ]
        if self.dry_run:
            return True, f"[DRY-RUN] Would block {len(domains)} phishing/spyware domains in {self.hosts_path}"
        try:
            current = self._strip_section(self.hosts_path.read_text(encoding="utf-8", errors="ignore"))
            block_lines = [self.START_MARK] + [f"0.0.0.0 {d}" for d in domains] + [self.END_MARK]
            self.hosts_path.write_text(current + "\n" + "\n".join(block_lines) + "\n", encoding="utf-8")
            return True, f"Blocked {len(domains)} phishing/spyware domains in {self.hosts_path}"
        except Exception as exc:
            return False, f"Could not update hosts file (run as Admin/sudo): {exc}"

    def remove_from_hosts(self) -> tuple[bool, str]:
        if self.dry_run:
            return True, f"[DRY-RUN] Would remove LanLatch section from {self.hosts_path}"
        try:
            current = self.hosts_path.read_text(encoding="utf-8", errors="ignore")
            self.hosts_path.write_text(self._strip_section(current), encoding="utf-8")
            return True, "Removed LanLatch Anti-Phishing & Spyware section from hosts file."
        except Exception as exc:
            return False, str(exc)


class FirewallManager:
    """Cross-platform native OS firewall wrapper (Windows netsh, Linux ufw/iptables, macOS pfctl)."""

    def __init__(self, dry_run: bool = False):
        self.os_name = platform.system().lower()
        self.dry_run = dry_run

    def _run(self, cmd: list) -> tuple[bool, str]:
        if self.dry_run:
            return True, f"[DRY-RUN] Would run: {' '.join(cmd)}"
        try:
            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=10)
            ok = proc.returncode == 0
            msg = (proc.stdout or proc.stderr or "").strip()
            return ok, msg
        except Exception as exc:
            return False, str(exc)

    def block_ip(self, ip: str) -> tuple[bool, str]:
        if not is_valid_ip(ip):
            return False, "Invalid IP address"
        if self.dry_run:
            return True, f"[DRY-RUN] Simulated firewall rule for {ip}"
        rule = f"LanLatch_Block_{ip.replace('.', '_').replace(':', '_')}"

        if self.os_name == "windows":
            # Only block INBOUND connections so normal outbound web browsing is never broken
            return self._run([
                "netsh", "advfirewall", "firewall", "add", "rule",
                f"name={rule}_IN", "dir=in", "action=block", f"remoteip={ip}"
            ])

        if self.os_name == "linux":
            if shutil.which("ufw"):
                return self._run(["ufw", "insert", "1", "deny", "from", ip, "to", "any"])
            if shutil.which("iptables"):
                return self._run(["iptables", "-I", "INPUT", "-s", ip, "-j", "DROP"])
            return False, "Neither ufw nor iptables found"

        if self.os_name == "darwin":
            return self._run(["pfctl", "-t", "lanlatch_blocked", "-T", "add", ip])

        return False, f"Unsupported OS: {self.os_name}"

    def unblock_ip(self, ip: str) -> tuple[bool, str]:
        if not is_valid_ip(ip):
            return False, "Invalid IP address"
        if self.dry_run:
            return True, f"[DRY-RUN] Simulated firewall unblock for {ip}"
        rule = f"LanLatch_Block_{ip.replace('.', '_').replace(':', '_')}"

        if self.os_name == "windows":
            ok1, m1 = self._run(["netsh", "advfirewall", "firewall", "delete", "rule", f"name={rule}_IN"])
            ok2, m2 = self._run(["netsh", "advfirewall", "firewall", "delete", "rule", f"name={rule}_OUT"])
            return (ok1 or ok2), (m1 or m2)

        if self.os_name == "linux":
            if shutil.which("ufw"):
                return self._run(["ufw", "delete", "deny", "from", ip, "to", "any"])
            if shutil.which("iptables"):
                return self._run(["iptables", "-D", "INPUT", "-s", ip, "-j", "DROP"])
            return False, "Neither ufw nor iptables found"

        if self.os_name == "darwin":
            return self._run(["pfctl", "-t", "lanlatch_blocked", "-T", "delete", ip])

        return False, f"Unsupported OS: {self.os_name}"

    def unblock_all_rules(self) -> tuple[bool, str]:
        """Removes all LanLatch firewall rules from the OS (even from previous sessions)."""
        if self.dry_run:
            return True, "[DRY-RUN] Would remove all LanLatch firewall rules"
        if self.os_name == "windows":
            return self._run([
                "powershell", "-NoProfile", "-Command",
                "Get-NetFirewallRule | Where-Object { $_.DisplayName -like 'LanLatch_Block_*' } | Remove-NetFirewallRule"
            ])
        if self.os_name == "darwin":
            return self._run(["pfctl", "-t", "lanlatch_blocked", "-T", "flush"])
        return True, "Cleared tracked rules."


class HoneypotTrap:
    """Legal, strictly local decoy TCP listener that catches & auto-blocks scanners touching unused ports."""

    def __init__(self, engine: "LanLatchEngine", ports: list[int]):
        self.engine = engine
        self.ports = [p for p in ports if 1024 <= p <= 65535 or p in (23,)]
        self.sockets = []
        self.active_ports = []

    def start(self):
        for port in self.ports:
            try:
                srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                srv.bind(("0.0.0.0", port))
                srv.listen(5)
                srv.settimeout(2.0)
                self.sockets.append(srv)
                self.active_ports.append(port)
                threading.Thread(target=self._accept_loop, args=(srv, port), daemon=True).start()
            except OSError:
                continue

    def _accept_loop(self, srv: socket.socket, port: int):
        while self.engine.running:
            try:
                conn, addr = srv.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            remote_ip = addr[0]
            try:
                # Defensive tarpit: waste automated scanner threads briefly before dropping
                conn.settimeout(2.0)
                conn.sendall(b"220 Service Ready\r\n")
                for _ in range(4):
                    if not self.engine.running:
                        break
                    time.sleep(1.5)
                    conn.sendall(b" ")
            except Exception:
                pass
            finally:
                try:
                    conn.close()
                except Exception:
                    pass
            with self.engine.lock:
                if not self.engine.is_trusted_ip(remote_ip) and remote_ip not in self.engine.blocked:
                    self.engine._record_threat(
                        remote_ip,
                        f"Honeypot Decoy Trap Triggered (Port {port})",
                        "critical",
                        [port],
                        1,
                        process_name=f"LanLatch Decoy :{port}",
                        force_auto_block=True,
                    )

    def stop(self):
        for srv in self.sockets:
            try:
                srv.close()
            except Exception:
                pass


class LanLatchEngine:
    def __init__(self, blacklist_path: Path, dry_run: bool = False, port_scan_threshold: int = 8, flood_threshold: int = 20, ban_hours: int = 24):
        self.lock = threading.Lock()
        self.firewall = FirewallManager(dry_run=dry_run)
        self.blacklist_path = blacklist_path
        self.dry_run = dry_run
        self.auto_block = False
        self.auto_block_blacklist = True
        self.ban_hours = max(0, int(ban_hours))
        self.port_scan_threshold = port_scan_threshold
        self.flood_threshold = flood_threshold
        self.whitelist_path = blacklist_path.parent / "whitelist.txt"
        self.whitelist = get_local_ips()
        self._load_user_whitelist()
        self.allow_private_lan = True  # Never block home LAN devices (TVs, phones, Plex/Channels clients)
        self.allowed_ports = set(DEFAULT_ALLOWED_PORTS)
        self.blacklist_ips = set()
        self.blacklist_nets = []
        self.alerts = []
        self.blocked = {}
        self.offender_strikes = collections.Counter()  # Escalates repeat attackers
        self.honeypot_ports = []
        self.next_alert_id = 1
        self.recent_events = collections.deque()
        self.live_logs = collections.deque(maxlen=200)
        self.connections_count = 0
        self.running = True
        self.load_blacklist()
        self.add_log(
            f"LanLatch agent initialized ({platform.system()}, {'Dry-Run' if dry_run else 'Active Firewall'}, "
            f"{len(self.blacklist_ips) + len(self.blacklist_nets)} blacklist entries).",
            "info",
        )

    def add_log(self, message: str, level: str = "info"):
        ts = datetime.now().strftime("%H:%M:%S")
        entry = {"time": ts, "level": level, "message": message}
        with self.lock:
            self.live_logs.appendleft(entry)
        print(f"[{ts}] [{level.upper()}] {message}")

    def _add_log_unlocked(self, message: str, level: str = "info"):
        ts = datetime.now().strftime("%H:%M:%S")
        self.live_logs.appendleft({"time": ts, "level": level, "message": message})
        print(f"[{ts}] [{level.upper()}] {message}")

    def _load_user_whitelist(self):
        if self.whitelist_path.exists():
            for line in self.whitelist_path.read_text(encoding="utf-8", errors="ignore").splitlines():
                token = line.split("#")[0].strip()
                if token and is_valid_ip(token):
                    self.whitelist.add(token)

    def _save_user_whitelist_unlocked(self):
        try:
            self.whitelist_path.parent.mkdir(parents=True, exist_ok=True)
            lines = ["# LanLatch User-Trusted Safe Whitelist (one IP per line)"] + sorted(self.whitelist)
            self.whitelist_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
        except Exception:
            pass

    def trust_ip(self, ip: str) -> tuple[bool, str]:
        if not is_valid_ip(ip):
            return False, "Invalid IP address"
        with self.lock:
            self.whitelist.add(ip)
            self._save_user_whitelist_unlocked()
            self.alerts = [a for a in self.alerts if a["ip"] != ip]
            self.recent_events = collections.deque(
                e for e in self.recent_events if e[1] != ip
            )
            was_blocked = ip in self.blocked
            if was_blocked:
                self.firewall.unblock_ip(ip)
                self.blocked.pop(ip, None)
            self._add_log_unlocked(f"Trusted IP {ip} (added to Safe Whitelist & cleared alerts).", "info")
        return True, f"Trusted {ip}"

    def remove_whitelist_ip(self, ip: str) -> tuple[bool, str]:
        if ip in ("127.0.0.1", "::1"):
            return False, "Cannot remove loopback"
        with self.lock:
            self.whitelist.discard(ip)
            self._save_user_whitelist_unlocked()
            self._add_log_unlocked(f"Removed {ip} from Safe Whitelist.", "info")
        return True, f"Removed {ip}"

    def load_blacklist(self):
        ips = set()
        nets = []
        if self.blacklist_path.exists():
            for line in self.blacklist_path.read_text(encoding="utf-8", errors="ignore").splitlines():
                token = line.split("#")[0].split(";")[0].strip()
                if not token or token in self.whitelist:
                    continue
                if "/" in token:
                    try:
                        nets.append(ipaddress.ip_network(token, strict=False))
                    except ValueError:
                        pass
                elif is_valid_ip(token):
                    ips.add(token)
        with self.lock:
            self.blacklist_ips = ips
            self.blacklist_nets = nets

    def is_trusted_ip(self, ip: str) -> bool:
        if ip in self.whitelist:
            return True
        if self.allow_private_lan:
            try:
                addr = ipaddress.ip_address(ip)
                if addr.is_private or addr.is_loopback or addr.is_link_local or addr.is_multicast:
                    return True
            except ValueError:
                pass
        return False

    def is_blacklisted(self, ip: str) -> bool:
        if ip in self.blacklist_ips:
            return True
        try:
            addr = ipaddress.ip_address(ip)
            return any(addr in net for net in self.blacklist_nets)
        except ValueError:
            return False

    def run_local_self_audit(self) -> list[dict]:
        """White-hat local self-audit: checks which ports are listening on this computer."""
        os_name = platform.system().lower()
        cmd = ["netstat", "-ano"] if os_name == "windows" else (
            ["ss", "-tuln"] if shutil.which("ss") else ["netstat", "-an"]
        )
        findings = []
        seen_ports = set()
        try:
            out = subprocess.check_output(cmd, text=True, stderr=subprocess.DEVNULL, timeout=5)
            port_re = re.compile(r"(0\.0\.0\.0|\*|\[::\]|127\.0\.0\.1)[:.](\d+)")
            for line in out.splitlines():
                if "LISTEN" not in line.upper():
                    continue
                m = port_re.search(line)
                if not m:
                    continue
                bind_addr, port_str = m.group(1), m.group(2)
                port = int(port_str)
                if port in seen_ports:
                    continue
                seen_ports.add(port)
                is_public = bind_addr in ("0.0.0.0", "*", "[::]")
                if port in RISKY_EXPOSED_PORTS and is_public:
                    svc, advice = RISKY_EXPOSED_PORTS[port]
                    findings.append({
                        "port": port,
                        "service": svc,
                        "exposure": "All Interfaces (0.0.0.0)",
                        "risk": "high",
                        "recommendation": advice,
                    })
                elif port in self.honeypot_ports:
                    findings.append({
                        "port": port,
                        "service": "LanLatch Decoy Trap",
                        "exposure": "Active Honeypot",
                        "risk": "safe",
                        "recommendation": "Intentionally listening as a decoy trap.",
                    })
        except Exception:
            pass
        return findings

    def trace_ip_location(self, ip: str) -> dict:
        """Traces approximate city/country, ISP, and ASN via ipwho.is with automatic ip-api.com fallback."""
        if not is_valid_ip(ip):
            return {"ok": False, "error": "Invalid IP"}
        # Primary: ipwho.is (HTTPS)
        try:
            req = urllib.request.Request(f"https://ipwho.is/{ip}", headers={"User-Agent": "LanLatch/1.0"})
            with urllib.request.urlopen(req, timeout=6) as resp:
                data = json.loads(resp.read().decode("utf-8", errors="ignore"))
            if data.get("success", True) is not False:
                conn = data.get("connection") or {}
                res = {
                    "ok": True,
                    "ip": ip,
                    "city": data.get("city", ""),
                    "region": data.get("region", ""),
                    "country": data.get("country", ""),
                    "isp": conn.get("isp") or conn.get("org") or "Unknown",
                    "asn": f"AS{conn['asn']}" if conn.get("asn") else "Unknown",
                    "latitude": data.get("latitude"),
                    "longitude": data.get("longitude"),
                }
                self.add_log(f"Traced IP {ip} -> {res['city']}, {res['country']} ({res['isp']})", "info")
                return res
        except Exception:
            pass

        # Fallback: ip-api.com (HTTP, avoids local SSL cert issues)
        try:
            req = urllib.request.Request(f"http://ip-api.com/json/{ip}", headers={"User-Agent": "LanLatch/1.0"})
            with urllib.request.urlopen(req, timeout=6) as resp:
                data = json.loads(resp.read().decode("utf-8", errors="ignore"))
            if data.get("status") == "success":
                res = {
                    "ok": True,
                    "ip": ip,
                    "city": data.get("city", ""),
                    "region": data.get("regionName", ""),
                    "country": data.get("country", ""),
                    "isp": data.get("isp") or data.get("org") or "Unknown",
                    "asn": data.get("as") or "Unknown",
                    "latitude": data.get("lat"),
                    "longitude": data.get("lon"),
                }
                self.add_log(f"Traced IP {ip} -> {res['city']}, {res['country']} ({res['isp']})", "info")
                return res
            return {"ok": False, "error": data.get("message", "Lookup failed")}
        except Exception as exc:
            self.add_log(f"IP trace failed for {ip}: {exc}", "warn")
            return {"ok": False, "error": str(exc)}

    def lookup_rdap_abuse_email(self, ip: str) -> str:
        """Queries free public RDAP to find the attacker network's registered abuse email."""
        try:
            req = urllib.request.Request(f"https://rdap.arin.net/registry/ip/{ip}", headers={"User-Agent": "LanLatch/1.0"})
            with urllib.request.urlopen(req, timeout=8) as resp:
                raw = resp.read().decode("utf-8", errors="ignore")
            emails = re.findall(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}", raw)
            for em in emails:
                if "abuse" in em.lower():
                    return em
            return emails[0] if emails else ""
        except Exception:
            return ""

    def generate_abuse_report(self, ip: str) -> str:
        """Generates a clean forensic abuse report ready to submit to an ISP or AbuseIPDB."""
        with self.lock:
            block_rec = self.blocked.get(ip)
            alert_recs = [a for a in self.alerts if a["ip"] == ip]
        utc_now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
        reason = block_rec["reason"] if block_rec else (alert_recs[0]["type"] if alert_recs else "Suspicious Network Intrusion")
        ports = alert_recs[0]["ports"] if alert_recs else "Logged by OS firewall"
        hits = alert_recs[0]["hits"] if alert_recs else "Multiple"
        return (
            f"=== LanLatch™ Network Abuse Incident Report ===\n"
            f"Generated (UTC): {utc_now}\n"
            f"Source IP:       {ip}\n"
            f"Incident Type:   {reason}\n"
            f"Targeted Ports:  {ports}\n"
            f"Observed Hits:   {hits}\n"
            f"Action Taken:    Blocked locally via native OS firewall\n"
            f"Reporter Host:   {platform.system()} (LanLatch™ Intrusion Blocker)\n"
            f"\nNotes for ISP Abuse Team:\n"
            f"The above IP address performed unauthorized scanning or connection attempts\n"
            f"against this host. Please investigate or mitigate abusive traffic from this host.\n"
        )

    def _get_windows_pid_map(self) -> dict[str, str]:
        mapping = {}
        try:
            out = subprocess.check_output(["tasklist", "/FO", "CSV", "/NH"], text=True, stderr=subprocess.DEVNULL, timeout=4)
            for line in out.splitlines():
                parts = [p.strip('"') for p in line.split('","')]
                if len(parts) >= 2:
                    mapping[parts[1]] = parts[0]
        except Exception:
            pass
        return mapping

    def _parse_netstat_connections(self) -> list[tuple[str, int, int, str]]:
        os_name = platform.system().lower()
        pid_map = self._get_windows_pid_map() if os_name == "windows" else {}
        cmd = ["netstat", "-ano"] if os_name == "windows" else (
            ["ss", "-tunp"] if shutil.which("ss") else ["netstat", "-an"]
        )
        try:
            out = subprocess.check_output(cmd, text=True, stderr=subprocess.DEVNULL, timeout=5)
        except Exception:
            return []

        results = []
        ip_port_re = re.compile(r"(\d{1,3}(?:\.\d{1,3}){3})[:.](\d+)")
        ss_proc_re = re.compile(r'users:\(\("([^"]+)"')

        for line in out.splitlines():
            matches = ip_port_re.findall(line)
            if len(matches) >= 2:
                _, local_port_str = matches[0]
                remote_ip, remote_port_str = matches[1]
                if remote_ip in ("0.0.0.0", "127.0.0.1") or not is_valid_ip(remote_ip):
                    continue
                proc_name = "System / Unknown"
                if os_name == "windows":
                    tokens = line.split()
                    if tokens and tokens[-1].isdigit():
                        proc_name = pid_map.get(tokens[-1], f"PID {tokens[-1]}")
                else:
                    m = ss_proc_re.search(line)
                    if m:
                        proc_name = m.group(1)
                try:
                    results.append((remote_ip, int(local_port_str), int(remote_port_str), proc_name))
                except ValueError:
                    continue
        return results

    def expire_timed_blocks(self):
        now = time.time()
        expired = []
        with self.lock:
            for ip, info in list(self.blocked.items()):
                exp_ts = info.get("expiresAtTs")
                if exp_ts and now >= exp_ts:
                    expired.append(ip)
        for ip in expired:
            self.unblock_ip(ip)

    def scan_once(self):
        self.expire_timed_blocks()
        now = time.time()
        conns = self._parse_netstat_connections()
        with self.lock:
            self.connections_count = len(conns)
            for remote_ip, local_port, remote_port, proc_name in conns:
                if self.is_trusted_ip(remote_ip) or remote_ip in self.blocked:
                    continue
                # Skip normal outbound web/DNS (remote ports 80, 443, 53, 123) and allowed local apps (Plex, Channels DVR)
                if local_port in self.allowed_ports or remote_port in self.allowed_ports:
                    continue
                if self.is_blacklisted(remote_ip):
                    self._record_threat(
                        remote_ip,
                        "Threat Blacklist Match (Known Attacker IP)",
                        "critical",
                        [local_port],
                        1,
                        process_name=proc_name,
                        force_auto_block=self.auto_block_blacklist,
                    )
                    continue
                self.recent_events.append((now, remote_ip, local_port, remote_port, proc_name))

            while self.recent_events and now - self.recent_events[0][0] > 30:
                self.recent_events.popleft()

            ports_by_ip = collections.defaultdict(set)
            hits_by_ip = collections.Counter()
            c2_hits = collections.defaultdict(set)
            proc_by_ip = {}

            for _, rip, lport, rport, pname in self.recent_events:
                ports_by_ip[rip].add(lport)
                hits_by_ip[rip] += 1
                proc_by_ip[rip] = pname
                if rport in SPYWARE_C2_PORTS or lport in SPYWARE_C2_PORTS:
                    c2_hits[rip].add(rport if rport in SPYWARE_C2_PORTS else lport)

            for rip, ports in ports_by_ip.items():
                if self.is_trusted_ip(rip) or rip in self.blocked:
                    continue
                reason = None
                severity = "medium"
                if c2_hits.get(rip):
                    reason = "Suspected Spyware / RAT Outbound Beaconing"
                    severity = "critical"
                elif len(ports) >= self.port_scan_threshold:
                    reason = "Port Scan Detected"
                    severity = "high"
                elif hits_by_ip[rip] >= self.flood_threshold:
                    reason = "Connection Flood / Brute-Force Spike"
                    severity = "critical"

                if reason:
                    self._record_threat(
                        rip, reason, severity, sorted(ports), hits_by_ip[rip],
                        process_name=proc_by_ip.get(rip, "System / Unknown")
                    )

    def _make_block_record(self, ip: str, reason: str, detail: str) -> dict:
        self.offender_strikes[ip] += 1
        strikes = self.offender_strikes[ip]
        effective_hours = 0 if strikes >= 3 else (self.ban_hours * 7 if strikes == 2 and self.ban_hours > 0 else self.ban_hours)
        expires_ts = None
        expires_label = "Permanent (Repeat Offender)" if strikes >= 3 else "Permanent"
        if effective_hours > 0:
            expires_ts = time.time() + effective_hours * 3600
            exp_dt = datetime.now() + timedelta(hours=effective_hours)
            tag = f"Strike {strikes} • " if strikes > 1 else ""
            expires_label = f"{tag}Auto-unblocks in {effective_hours}h ({exp_dt.strftime('%H:%M')})"
        return {
            "ip": ip,
            "reason": reason,
            "blockedAt": datetime.now().strftime("%H:%M:%S"),
            "expiresAtTs": expires_ts,
            "expiresLabel": expires_label,
            "ruleName": f"LanLatch_Block_{ip.replace('.', '_')}",
            "detail": detail,
        }

    def _record_threat(self, ip: str, reason: str, severity: str, ports: list, hits: int, process_name: str = "System / Unknown", force_auto_block: bool = False):
        if any(a["ip"] == ip for a in self.alerts):
            return
        if self.auto_block or force_auto_block:
            ok, msg = self.firewall.block_ip(ip)
            if ok:
                self.blocked[ip] = self._make_block_record(ip, f"{reason} (Auto-Blocked)", msg)
                self._add_log_unlocked(f"Auto-blocked {ip} ({reason}) [{process_name}]", "warn")
                return

        self._add_log_unlocked(f"Alert [{severity.upper()}]: {ip} — {reason} [{process_name}]", "error")
        self.alerts.insert(0, {
            "id": self.next_alert_id,
            "ip": ip,
            "type": reason,
            "severity": severity,
            "process": process_name,
            "ports": ", ".join(str(p) for p in ports[:6]) + (f" (+{len(ports)-6} more)" if len(ports) > 6 else ""),
            "hits": hits,
            "time": datetime.now().strftime("%H:%M:%S"),
            "status": "active"
        })
        self.next_alert_id += 1
        self.alerts = self.alerts[:100]

    def block_ip(self, ip: str, reason: str = "Manual Block") -> tuple[bool, str]:
        with self.lock:
            if self.is_trusted_ip(ip):
                self._add_log_unlocked(f"Skipped blocking trusted IP {ip}", "info")
                return False, f"{ip} is protected (Safe Whitelist / Home LAN)"
            ok, msg = self.firewall.block_ip(ip)
            if ok:
                self.blocked[ip] = self._make_block_record(ip, reason, msg)
                self.alerts = [a for a in self.alerts if a["ip"] != ip]
                self._add_log_unlocked(f"Blocked inbound IP {ip} — {reason}", "warn")
            else:
                self._add_log_unlocked(f"Failed to block {ip}: {msg}", "error")
            return ok, msg

    def unblock_ip(self, ip: str) -> tuple[bool, str]:
        with self.lock:
            ok, msg = self.firewall.unblock_ip(ip)
            self.blocked.pop(ip, None)
            self._add_log_unlocked(f"Unblocked IP {ip}", "info")
            return ok, msg

    def unblock_all(self) -> int:
        with self.lock:
            ips = list(self.blocked.keys())
        for ip in ips:
            self.unblock_ip(ip)
        self.firewall.unblock_all_rules()
        self.add_log("Removed all LanLatch firewall rules.", "info")
        return len(ips)

    def get_state(self) -> dict:
        with self.lock:
            return {
                "os": platform.system(),
                "dryRun": self.dry_run,
                "autoBlock": self.auto_block,
                "autoBlockBlacklist": self.auto_block_blacklist,
                "banHours": self.ban_hours,
                "honeypotPorts": list(self.honeypot_ports),
                "blacklistCount": len(self.blacklist_ips) + len(self.blacklist_nets),
                "connectionsPerMin": self.connections_count,
                "portScanThreshold": self.port_scan_threshold,
                "floodThreshold": self.flood_threshold,
                "alerts": list(self.alerts),
                "blocked": list(self.blocked.values()),
                "allowPrivateLan": self.allow_private_lan,
                "allowedPorts": sorted(self.allowed_ports),
                "whitelist": sorted(self.whitelist),
                "logs": list(self.live_logs),
            }


def make_handler(engine: LanLatchEngine, web_root: Path):
    class Handler(BaseHTTPRequestHandler):
        def _send_json(self, code: int, data: dict):
            body = json.dumps(data).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Access-Control-Allow-Origin", "*")
            self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
            self.send_header("Access-Control-Allow-Headers", "Content-Type")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_OPTIONS(self):
            self._send_json(200, {"ok": True})

        def do_GET(self):
            if self.path == "/api/status":
                return self._send_json(200, engine.get_state())
            if self.path == "/api/audit":
                return self._send_json(200, {"findings": engine.run_local_self_audit()})
            if self.path in ("/", "/index.html"):
                index_file = web_root / "index.html"
                if index_file.exists():
                    content = index_file.read_bytes()
                    self.send_response(200)
                    self.send_header("Content-Type", "text/html; charset=utf-8")
                    self.send_header("Content-Length", str(len(content)))
                    self.end_headers()
                    self.wfile.write(content)
                    return
            self._send_json(404, {"error": "Not found"})

        def do_POST(self):
            length = int(self.headers.get("Content-Length", "0"))
            raw = self.rfile.read(length) if length > 0 else b"{}"
            try:
                payload = json.loads(raw.decode("utf-8"))
            except Exception:
                return self._send_json(400, {"error": "Invalid JSON"})

            if self.path == "/api/block":
                ok, msg = engine.block_ip(payload.get("ip", ""), payload.get("reason", "Manual Block"))
                return self._send_json(200 if ok else 400, {"ok": ok, "message": msg})

            if self.path == "/api/unblock":
                ok, msg = engine.unblock_ip(payload.get("ip", ""))
                return self._send_json(200 if ok else 400, {"ok": ok, "message": msg})

            if self.path == "/api/unblock-all":
                count = engine.unblock_all()
                return self._send_json(200, {"ok": True, "removed": count})

            if self.path == "/api/clear-logs":
                with engine.lock:
                    engine.live_logs.clear()
                return self._send_json(200, {"ok": True})

            if self.path == "/api/ai-chat":
                question = str(payload.get("question", "")).strip()
                if not question:
                    return self._send_json(400, {"ok": False, "error": "Empty question"})
                # Auto-detect installed local Ollama models and feed live host context
                try:
                    model_name = str(payload.get("model", "")).strip()
                    if not model_name:
                        tags_req = urllib.request.Request("http://127.0.0.1:11434/api/tags")
                        with urllib.request.urlopen(tags_req, timeout=3) as tresp:
                            tags_data = json.loads(tresp.read().decode("utf-8", errors="ignore"))
                        installed = [m.get("name", "") for m in tags_data.get("models", []) if m.get("name")]
                        preferred = ["phi3:latest", "llama3.2:latest", "llama3.2", "llama3.1", "mistral:latest", "gemma2:latest"]
                        model_name = next((p for p in preferred if p in installed), installed[0] if installed else "phi3:latest")

                    with engine.lock:
                        alerts_snap = list(engine.alerts[:8])
                        blocked_snap = list(engine.blocked.values())[:8]
                        logs_snap = list(engine.live_logs)[:10]
                        auto_blk = engine.auto_block
                        conns_cnt = engine.connections_count

                    alerts_txt = "; ".join(
                        f"{a['ip']} ({a['type']}, sev={a['severity']}, app={a.get('process','?')}, ports={a['ports']}, hits={a['hits']})"
                        for a in alerts_snap
                    ) or "None"
                    blocked_txt = "; ".join(f"{b['ip']} ({b['reason']})" for b in blocked_snap) or "None"
                    logs_txt = " | ".join(f"[{l['time']}] {l['message']}" for l in logs_snap) or "None"

                    sys_prompt = (
                        "You are LanLatch Cyber Expert AI, a sharp, concise white-hat cybersecurity specialist built into LanLatch. "
                        "Never give offensive or hack-back instructions. Use the live host telemetry below to answer specifically and practically (under 140 words).\n"
                        f"Host OS: {platform.system()} | Connections/min: {conns_cnt} | Auto-Block: {'ON' if auto_blk else 'OFF'}\n"
                        f"Active Alerts ({len(alerts_snap)}): {alerts_txt}\n"
                        f"Blocked IPs ({len(blocked_snap)}): {blocked_txt}\n"
                        f"Recent Live Logs: {logs_txt}"
                    )
                    req_body = json.dumps({
                        "model": model_name,
                        "prompt": f"{sys_prompt}\n\nUser: {question}\nAssistant:",
                        "stream": False,
                    }).encode("utf-8")
                    req = urllib.request.Request(
                        "http://127.0.0.1:11434/api/generate",
                        data=req_body,
                        headers={"Content-Type": "application/json"},
                    )
                    with urllib.request.urlopen(req, timeout=30) as resp:
                        data = json.loads(resp.read().decode("utf-8", errors="ignore"))
                    reply_txt = data.get("response", "").strip()
                    if reply_txt:
                        return self._send_json(200, {"ok": True, "source": f"ollama ({model_name})", "reply": reply_txt})
                    return self._send_json(200, {"ok": True, "source": "builtin", "reply": ""})
                except Exception:
                    return self._send_json(200, {"ok": True, "source": "builtin", "reply": ""})

            if self.path == "/api/trace":
                ip = str(payload.get("ip", "")).strip()
                res = engine.trace_ip_location(ip)
                return self._send_json(200 if res.get("ok") else 400, res)

            if self.path == "/api/abuse-report":
                ip = str(payload.get("ip", "")).strip()
                if not is_valid_ip(ip):
                    return self._send_json(400, {"ok": False, "message": "Invalid IP"})
                return self._send_json(200, {"ok": True, "report": engine.generate_abuse_report(ip), "abuseEmail": engine.lookup_rdap_abuse_email(ip)})

            if self.path == "/api/blacklist":
                entry = str(payload.get("ip", "")).strip()
                try:
                    ipaddress.ip_network(entry, strict=False)
                except ValueError:
                    return self._send_json(400, {"ok": False, "message": "Invalid IP or CIDR"})
                with open(engine.blacklist_path, "a", encoding="utf-8") as f:
                    f.write(f"\n{entry}\n")
                engine.load_blacklist()
                return self._send_json(200, {"ok": True})

            if self.path == "/api/config":
                with engine.lock:
                    if "autoBlock" in payload:
                        engine.auto_block = bool(payload["autoBlock"])
                    if "autoBlockBlacklist" in payload:
                        engine.auto_block_blacklist = bool(payload["autoBlockBlacklist"])
                    if "banHours" in payload:
                        engine.ban_hours = max(0, int(payload["banHours"]))
                    if "portScanThreshold" in payload:
                        engine.port_scan_threshold = max(3, int(payload["portScanThreshold"]))
                    if "floodThreshold" in payload:
                        engine.flood_threshold = max(5, int(payload["floodThreshold"]))
                return self._send_json(200, {"ok": True, "state": engine.get_state()})

            if self.path == "/api/whitelist":
                ip = str(payload.get("ip", "")).strip()
                ok, msg = engine.trust_ip(ip)
                return self._send_json(200 if ok else 400, {"ok": ok, "message": msg})

            if self.path == "/api/whitelist/remove":
                ip = str(payload.get("ip", "")).strip()
                ok, msg = engine.remove_whitelist_ip(ip)
                return self._send_json(200 if ok else 400, {"ok": ok, "message": msg})

            if self.path == "/api/dismiss":
                alert_id = payload.get("id")
                ip = str(payload.get("ip", "")).strip()
                with engine.lock:
                    engine.alerts = [
                        a for a in engine.alerts
                        if (alert_id is None or a["id"] != alert_id) and (not ip or a["ip"] != ip)
                    ]
                    engine._add_log_unlocked(f"Dismissed alert for {ip or alert_id}.", "info")
                return self._send_json(200, {"ok": True})

            if self.path == "/api/clear-alerts":
                with engine.lock:
                    engine.alerts.clear()
                    engine._add_log_unlocked("Cleared all active alerts.", "info")
                return self._send_json(200, {"ok": True})

            self._send_json(404, {"error": "Unknown endpoint"})

        def log_message(self, format, *args):
            return

    return Handler


def main():
    parser = argparse.ArgumentParser(description="LanLatch™ — Free Local Network Intrusion Detector & Blocker")
    parser.add_argument("--port", type=int, default=8765, help="Local dashboard port (default: 8765)")
    parser.add_argument("--ban-hours", type=int, default=24, help="Auto-unblock duration in hours (0 = permanent, default: 24)")
    parser.add_argument("--honeypot-ports", type=str, default="2323,2222", help="Comma-separated local decoy trap ports (empty to disable)")
    parser.add_argument("--dry-run", action="store_true", help="Alert only; do not modify OS firewall")
    parser.add_argument("--no-browser", action="store_true", help="Do not auto-open the web browser")
    parser.add_argument("--sync-blacklist", action="store_true", help="Download fresh community hacker IP feeds into agent/blacklist.txt and exit")
    parser.add_argument("--no-sync", action="store_true", help="Skip automatic background blacklist sync on startup")
    parser.add_argument("--sync-domains", action="store_true", help="Download free phishing & spyware domain blocklists")
    parser.add_argument("--enable-domain-shield", action="store_true", help="Block phishing & spyware domains via OS hosts file")
    parser.add_argument("--disable-domain-shield", action="store_true", help="Remove LanLatch domain shield from OS hosts file")
    parser.add_argument("--unblock-all", action="store_true", help="Remove all tracked blocks and exit")
    args = parser.parse_args()

    web_root = resource_base_dir()
    blacklist_path = web_root / "agent" / "blacklist.txt"

    if args.sync_blacklist:
        print("LanLatch: Syncing community threat blacklists...")
        added = sync_community_blacklist(blacklist_path, get_local_ips())
        print(f"LanLatch: Done! Added {added} new malicious IP/CIDR entries to {blacklist_path}.")
        return

    domain_shield = DomainShieldManager(web_root / "agent" / "domain_blocklist.txt", dry_run=args.dry_run)
    if args.sync_domains:
        print("LanLatch: Syncing phishing & spyware domain blocklists...")
        count = domain_shield.sync_feeds()
        print(f"LanLatch: Saved {count} malicious domains to agent/domain_blocklist.txt.")
        return
    if args.enable_domain_shield:
        if not (web_root / "agent" / "domain_blocklist.txt").exists():
            domain_shield.sync_feeds()
        ok, msg = domain_shield.apply_to_hosts()
        print(f"LanLatch Domain Shield: {msg}")
        return
    if args.disable_domain_shield:
        ok, msg = domain_shield.remove_from_hosts()
        print(f"LanLatch Domain Shield: {msg}")
        return

    engine = LanLatchEngine(blacklist_path=blacklist_path, dry_run=args.dry_run, ban_hours=args.ban_hours)
    if args.unblock_all:
        ok, msg = engine.firewall.unblock_all_rules()
        print(f"LanLatch: Rollback complete. {msg}")
        return

    # Optional white-hat decoy honeypot trap
    hp_ports = [int(p.strip()) for p in args.honeypot_ports.split(",") if p.strip().isdigit()]
    honeypot = HoneypotTrap(engine, hp_ports)
    honeypot.start()
    engine.honeypot_ports = list(honeypot.active_ports)

    def monitor_loop():
        while engine.running:
            engine.scan_once()
            time.sleep(3)

    t = threading.Thread(target=monitor_loop, daemon=True)
    t.start()

    if not args.no_sync:
        def startup_sync():
            try:
                stale = (not blacklist_path.exists()) or (time.time() - blacklist_path.stat().st_mtime > 43200) or (len(engine.blacklist_ips) + len(engine.blacklist_nets) < 20)
                if stale:
                    added = sync_community_blacklist(blacklist_path, engine.whitelist)
                    engine.load_blacklist()
                    engine.add_log(f"Auto-synced live threat feeds (+{added} entries; {len(engine.blacklist_ips) + len(engine.blacklist_nets)} total).", "info")
            except Exception:
                pass
        threading.Thread(target=startup_sync, daemon=True).start()

    server = ThreadingHTTPServer(("127.0.0.1", args.port), make_handler(engine, web_root))
    url = f"http://127.0.0.1:{args.port}"
    mode_label = "DRY-RUN (Safe Alert Mode)" if args.dry_run else "ACTIVE FIREWALL MODE"
    ban_label = "Permanent" if args.ban_hours == 0 else f"{args.ban_hours}h auto-unblock"
    print(f"\n  LanLatch™ is running in {mode_label} ({ban_label})")
    print(f"  Loaded Blacklist Entries: {len(engine.blacklist_ips) + len(engine.blacklist_nets)}")
    if engine.honeypot_ports:
        print(f"  Decoy Honeypot Trap Active on Ports: {', '.join(str(p) for p in engine.honeypot_ports)}")
    print(f"  Dashboard: {url}")
    print("  Press Ctrl+C to stop.\n")

    if not args.no_browser:
        threading.Timer(1.0, lambda: webbrowser.open(url)).start()

    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nStopping LanLatch...")
        engine.running = False
        honeypot.stop()
        server.shutdown()


if __name__ == "__main__":
    main()
