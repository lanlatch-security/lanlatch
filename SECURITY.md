# Security Policy — LanLatch™

## Transparency & Permissions

LanLatch™ is free to use (Copyright © 2026 Jose Santiago — All Rights Reserved) and contains **zero telemetry, ads, or background tracking**.

- **Why Administrator / `sudo` is requested:** Modifying your computer's native firewall (`netsh advfirewall` on Windows, `pfctl` on macOS, `ufw`/`iptables` on Linux) requires elevated OS permissions.
- **Safe test mode:** You can run `lanlatch_agent.py --dry-run` without elevated permissions to inspect alerts without making any firewall changes.
- **Anti-lockout guard:** Loopback (`127.0.0.1`, `::1`), your local IP, your home router/gateway, and common DNS servers (`1.1.1.1`, `8.8.8.8`, `9.9.9.9`) are automatically protected on the Safe Whitelist.
- **Timed auto-unblock:** By default, firewall blocks expire automatically after **24 hours** (`--ban-hours 24`) to prevent permanent accidental lockouts.

## Verifying Downloads (SHA-256)

Every official standalone release built by GitHub Actions includes a `.sha256.txt` checksum file. Verify your download before running:

- **Windows (PowerShell):** `Get-FileHash LanLatch-Windows.exe -Algorithm SHA256`
- **macOS:** `shasum -a 256 LanLatch-macOS`
- **Linux:** `sha256sum LanLatch-Linux`

## Reporting a Vulnerability

If you discover a security bug or bypass in LanLatch™, please open a private security advisory on GitHub (**Security → Advisories → Report a vulnerability**) rather than posting an exploit publicly.
