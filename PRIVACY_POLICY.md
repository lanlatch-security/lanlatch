# Privacy Policy — LanLatch™

**Last Updated:** December 2, 2026

Your privacy is built into **LanLatch™** by design. **LanLatch™ collects zero personal data, zero telemetry, zero analytics, and zero usage tracking.**

---

## 1. Information We Do NOT Collect
Jose Santiago (the owner of **LanLatch™**) does **not** operate backend servers, user accounts, databases, or tracking scripts. We do **not** collect, store, sell, or share:
- Your name, email address, or account credentials
- Your IP address, network traffic logs, active connections, or firewall rules
- Passwords you test in the offline Password Checker or links you inspect in the Phishing Link Checker
- Your AI chat conversations or optional API keys

All intrusion monitoring, firewall blocking, password strength checks, and phishing URL checks run **100% locally** on your own device.

## 2. Local Browser & Device Storage
- **Web Dashboard:** If you choose to save your own Google AI Studio Gemini API key in the AI Assistant settings, it is stored **only** in your own browser's `localStorage` and can be cleared anytime with one click.
- **Local Python Agent:** Threat lists (`agent/blacklist.txt`, `agent/domain_blocklist.txt`) and runtime alert logs remain strictly on your own computer.

## 3. Optional Third-Party Connections
Because **LanLatch™** is hosted on GitHub Pages and offers optional lookups, your browser or local agent may connect directly to third-party services under their own privacy policies:
- **GitHub Pages:** Hosts the static website and may log standard web server metadata (such as IP address and browser user agent) per GitHub's Privacy Statement.
- **Public CDNs:** The web dashboard loads UI libraries (Tailwind CSS, Chart.js, Lucide icons, Google Fonts) from public CDNs.
- **Community Threat Feeds (Local Agent):** When syncing blacklists, the local agent downloads public lists from **Blocklist.de**, **Spamhaus DROP**, **URLHaus**, and **StevenBlack (GitHub)**.
- **Optional IP Geolocation & RDAP:** Only when you click **Trace IP** or request an ISP abuse contact does your browser/agent send the **queried attacker IP** to **ipwho.is** or **ARIN RDAP**.
- **Optional Voice & AI:** Using the microphone button invokes your browser's built-in Speech Recognition engine. Sending a message with your own Gemini API key sends that chat message directly from your browser to Google's Gemini API.
- **1-Click Email ISP:** Uses a standard `mailto:` link to open your own email client; **LanLatch™** never sees or sends your email.

## 4. Children's Privacy
**LanLatch™** is a general-audience network utility and does not knowingly collect personal information from anyone, including children under 13.

## 5. Changes to This Policy
Updates to this Privacy Policy will be posted directly in this repository (`PRIVACY_POLICY.md`) with a revised "Last Updated" date.
