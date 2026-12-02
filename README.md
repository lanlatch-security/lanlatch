# LanLatch — Free Network Intrusion Detector & Firewall Blocker

LanLatch is a free-to-use proprietary program anyone can run on Windows, macOS, or Linux to spot suspicious network activity (port scans, brute-force spikes, and unexpected connections) and block offending IPs with one click.

## How It Works

Web browsers do not allow websites to directly touch your computer's firewall. LanLatch combines two simple pieces:

1. **Free GitHub Pages Website (`index.html`)** — Gives anyone a friendly dashboard, interactive attack simulator, and 1-click download/setup guide.
2. **Zero-Dependency Local Agent (`agent/lanlatch_agent.py`)** — Runs on your computer using only Python 3's built-in libraries (no `pip install` needed) and blocks attackers using your OS's native firewall (`netsh advfirewall` on Windows, `pfctl` on macOS, `ufw`/`iptables` on Linux).

## Publish Your Website on GitHub Pages (Free, 2 Minutes)

1. Create a new **public** repository on [GitHub](https://github.com/new) (for example, `lanlatch`).
2. Upload all files from this folder (`index.html`, `agent/`, `start_windows.bat`, `start_mac_linux.sh`, `README.md`, `LICENSE`).
3. In your repository, go to **Settings → Pages**.
4. Under **Build and deployment**, set Source to **Deploy from a branch**, select **`main`** and **`/ (root)`**, and click **Save**.
5. After ~60 seconds, your website will be live at `https://<your-username>.github.io/lanlatch/`.

## Run on Your Computer

### Windows
- Download and unzip the repository.
- Right-click `start_windows.bat` and choose **Run as administrator** (required to add Windows Defender Firewall rules).
- Your browser will automatically open `http://127.0.0.1:8765`.

### macOS & Linux
```bash
chmod +x start_mac_linux.sh
sudo ./start_mac_linux.sh
```
*(Run without `sudo` to start in safe `--dry-run` alert-only mode.)*

## Built-In Safety Features
- **Safe Whitelist (Anti-Lockout):** Automatically protects `127.0.0.1`, your local IP, your home router/gateway, and common DNS servers (`1.1.1.1`, `8.8.8.8`, `9.9.9.9`).
- **Alert-Only Default:** Auto-Block starts OFF until you choose to enable it.
- **1-Click Rollback:** Remove any block or roll back all LanLatch rules anytime.

## License
Copyright © 2026 Jose Santiago. All Rights Reserved. Free for personal use only — selling, copying, modifying, or redistributing is prohibited (see `LICENSE`).
