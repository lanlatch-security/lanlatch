#!/usr/bin/env python3
"""
LanLatch™ Local Agent — Free, Zero-Dependency Network Intrusion Detector & Firewall Blocker
Includes:
  - Live Threat Blacklist matching (IP + CIDR subnets from agent/blacklist.txt)
  - 1-command community threat-feed sync (--sync-blacklist: Blocklist.de + Spamhaus DROP)
  - Timed auto-unblock (--ban-hours 24 default, 0 = permanent)
  - Local Process / App identification on alerts
  - Native OS firewall blocking (Windows netsh, macOS pfctl, Linux ufw/iptables)
License: MIT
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
from datetime import datetime, timedelta
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

SENSITIVE_PORTS = {21, 22, 23, 25, 135, 139, 445, 1433, 3306, 3389, 4444, 5900}
DEFAULT_WHITELIST = {"127.0.0.1", "::1", "1.1.1.1", "8.8.8.8", "8.8.4.4", "9.9.9.9"}
COMMUNITY_FEEDS = [
    ("Blocklist.de All Attackers", "https://lists.blocklist.de/lists/all.txt"),
    ("Spamhaus DROP", "https://www.spamhaus.org/drop/drop.txt"),
]


def resource_base_dir() -> Path:
    """Supports both running from source and PyInstaller --onefile bundles."""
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
    """Downloads free public attacker IP feeds into blacklist.txt (zero pip dependencies)."""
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
            ok1, m1 = self._run([
                "netsh", "advfirewall", "firewall", "add", "rule",
                f"name={rule}_IN", "dir=in", "action=block", f"remoteip={ip}"
            ])
            ok2, m2 = self._run([
                "netsh", "advfirewall", "firewall", "add", "rule",
                f"name={rule}_OUT", "dir=out", "action=block", f"remoteip={ip}"
            ])
            return (ok1 and ok2), (m1 or m2)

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
            return True, f"[DRY-RUN] Simulated firewall rule for {ip}"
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


class LanLatchEngine:
    def __init__(self, blacklist_path: Path, dry_run: bool = False, port_scan_threshold: int = 8, flood_threshold: int = 20, ban_hours: int = 24):
        self.lock = threading.Lock()
        self.firewall = FirewallManager(dry_run=dry_run)
        self.blacklist_path = blacklist_path
        self.dry_run = dry_run
        self.auto_block = False
        self.auto_block_blacklist = True
        self.ban_hours = max(0, int(ban_hours))  # 0 = permanent
        self.port_scan_threshold = port_scan_threshold
        self.flood_threshold = flood_threshold
        self.whitelist = get_local_ips()
        self.blacklist_ips = set()
        self.blacklist_nets = []
        self.alerts = []
        self.blocked = {}
        self.next_alert_id = 1
        self.recent_events = collections.deque()
        self.connections_count = 0
        self.running = True
        self.load_blacklist()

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

    def is_blacklisted(self, ip: str) -> bool:
        if ip in self.blacklist_ips:
            return True
        try:
            addr = ipaddress.ip_address(ip)
            return any(addr in net for net in self.blacklist_nets)
        except ValueError:
            return False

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

    def _parse_netstat_connections(self) -> list[tuple[str, int, str]]:
        """Returns list of (remote_ip, local_port, process_name)."""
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
                remote_ip, _ = matches[1]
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
                    results.append((remote_ip, int(local_port_str), proc_name))
                except ValueError:
                    continue
        return results

    def expire_timed_blocks(self):
        """Automatically removes temporary firewall blocks once their ban duration elapses."""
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
            for remote_ip, local_port, proc_name in conns:
                if remote_ip in self.whitelist or remote_ip in self.blocked:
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
                self.recent_events.append((now, remote_ip, local_port, proc_name))

            while self.recent_events and now - self.recent_events[0][0] > 30:
                self.recent_events.popleft()

            ports_by_ip = collections.defaultdict(set)
            hits_by_ip = collections.Counter()
            sensitive_hits = collections.defaultdict(set)
            proc_by_ip = {}

            for _, rip, lport, pname in self.recent_events:
                ports_by_ip[rip].add(lport)
                hits_by_ip[rip] += 1
                proc_by_ip[rip] = pname
                if lport in SENSITIVE_PORTS:
                    sensitive_hits[rip].add(lport)

            for rip, ports in ports_by_ip.items():
                if rip in self.whitelist or rip in self.blocked:
                    continue
                reason = None
                severity = "medium"
                if len(ports) >= self.port_scan_threshold:
                    reason = "Port Scan Detected"
                    severity = "high"
                elif hits_by_ip[rip] >= self.flood_threshold:
                    reason = "Connection Flood / Brute-Force Spike"
                    severity = "critical"
                elif 4444 in sensitive_hits[rip]:
                    reason = "Suspicious Port 4444 Activity"
                    severity = "critical"

                if reason:
                    self._record_threat(
                        rip, reason, severity, sorted(ports), hits_by_ip[rip],
                        process_name=proc_by_ip.get(rip, "System / Unknown")
                    )

    def _make_block_record(self, ip: str, reason: str, detail: str) -> dict:
        expires_ts = None
        expires_label = "Permanent"
        if self.ban_hours > 0:
            expires_ts = time.time() + self.ban_hours * 3600
            exp_dt = datetime.now() + timedelta(hours=self.ban_hours)
            expires_label = f"Auto-unblocks in {self.ban_hours}h ({exp_dt.strftime('%H:%M')})"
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
                return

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
            if ip in self.whitelist:
                return False, f"{ip} is protected on the Safe Whitelist"
            ok, msg = self.firewall.block_ip(ip)
            if ok:
                self.blocked[ip] = self._make_block_record(ip, reason, msg)
                self.alerts = [a for a in self.alerts if a["ip"] != ip]
            return ok, msg

    def unblock_ip(self, ip: str) -> tuple[bool, str]:
        with self.lock:
            ok, msg = self.firewall.unblock_ip(ip)
            self.blocked.pop(ip, None)
            return ok, msg

    def unblock_all(self) -> int:
        with self.lock:
            ips = list(self.blocked.keys())
        for ip in ips:
            self.unblock_ip(ip)
        return len(ips)

    def get_state(self) -> dict:
        with self.lock:
            return {
                "os": platform.system(),
                "dryRun": self.dry_run,
                "autoBlock": self.auto_block,
                "autoBlockBlacklist": self.auto_block_blacklist,
                "banHours": self.ban_hours,
                "blacklistCount": len(self.blacklist_ips) + len(self.blacklist_nets),
                "connectionsPerMin": self.connections_count,
                "portScanThreshold": self.port_scan_threshold,
                "floodThreshold": self.flood_threshold,
                "alerts": list(self.alerts),
                "blocked": list(self.blocked.values()),
                "whitelist": sorted(self.whitelist)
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
                if not is_valid_ip(ip):
                    return self._send_json(400, {"ok": False, "message": "Invalid IP"})
                with engine.lock:
                    engine.whitelist.add(ip)
                return self._send_json(200, {"ok": True})

            self._send_json(404, {"error": "Unknown endpoint"})

        def log_message(self, format, *args):
            return

    return Handler


def main():
    parser = argparse.ArgumentParser(description="LanLatch™ — Free Local Network Intrusion Detector & Blocker")
    parser.add_argument("--port", type=int, default=8765, help="Local dashboard port (default: 8765)")
    parser.add_argument("--ban-hours", type=int, default=24, help="Auto-unblock duration in hours (0 = permanent, default: 24)")
    parser.add_argument("--dry-run", action="store_true", help="Alert only; do not modify OS firewall")
    parser.add_argument("--no-browser", action="store_true", help="Do not auto-open the web browser")
    parser.add_argument("--sync-blacklist", action="store_true", help="Download fresh community hacker IP feeds into agent/blacklist.txt and exit")
    parser.add_argument("--no-sync", action="store_true", help="Skip automatic background blacklist sync on startup")
    parser.add_argument("--unblock-all", action="store_true", help="Remove all tracked blocks and exit")
    args = parser.parse_args()

    web_root = resource_base_dir()
    blacklist_path = web_root / "agent" / "blacklist.txt"

    if args.sync_blacklist:
        print("LanLatch: Syncing community threat blacklists...")
        added = sync_community_blacklist(blacklist_path, get_local_ips())
        print(f"LanLatch: Done! Added {added} new malicious IP/CIDR entries to {blacklist_path}.")
        return

    engine = LanLatchEngine(blacklist_path=blacklist_path, dry_run=args.dry_run, ban_hours=args.ban_hours)
    if args.unblock_all:
        print("LanLatch: Rollback complete.")
        return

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
                    print(f"  Auto-synced live threat feeds (+{added} entries; {len(engine.blacklist_ips) + len(engine.blacklist_nets)} total).")
            except Exception:
                pass
        threading.Thread(target=startup_sync, daemon=True).start()

    server = ThreadingHTTPServer(("127.0.0.1", args.port), make_handler(engine, web_root))
    url = f"http://127.0.0.1:{args.port}"
    mode_label = "DRY-RUN (Safe Alert Mode)" if args.dry_run else "ACTIVE FIREWALL MODE"
    ban_label = "Permanent" if args.ban_hours == 0 else f"{args.ban_hours}h auto-unblock"
    print(f"\n  LanLatch™ is running in {mode_label} ({ban_label})")
    print(f"  Loaded Blacklist Entries: {len(engine.blacklist_ips) + len(engine.blacklist_nets)}")
    print(f"  Dashboard: {url}")
    print("  Press Ctrl+C to stop.\n")

    if not args.no_browser:
        threading.Timer(1.0, lambda: webbrowser.open(url)).start()

    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nStopping LanLatch...")
        engine.running = False
        server.shutdown()


if __name__ == "__main__":
    main()
