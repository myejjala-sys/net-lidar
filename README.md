# NET.LIDAR // Monochrome FUI Network Traffic Analyzer

A localhost-only, monochrome telemetry dashboard connected live to **Wireshark (TShark)** on Windows. Zero external Python packages, zero JavaScript CDN dependencies, and real-time packet visualization on HTML5 Canvas 2D.

<!-- Screenshot placeholder: save a screenshot as docs/screenshot.png and uncomment below -->
<!-- ![NET.LIDAR Dashboard](docs/screenshot.png) -->

## Features

| Panel | Description |
| --- | --- |
| **01 // Spectral Throughput Topography** | Perspective additive point-cloud mountain (`X`: 60 s rolling time, `Z`: protocol band, `Y`: bitrate in `KBPS`/`MBPS`) with bright glowing peaks over a neutral gray zero baseline, `GAIN`/`TILT` sliders, and accurate screen-space hover readout. |
| **02 // Inbound vs Outbound Flow** | Live stippled waveform showing inbound vs outbound traffic, `NET DELTA` (`KB/S`), and a 6-band **Protocol Distribution** breakdown with `SYN/ACK` ratio and normalized entropy. |
| **03 // Packet Size Spectrogram** | Rolling **60-second** 72-bin histogram (`64B`–`1500B`) that updates dynamically as traffic changes. |
| **04 // Latency Scatter Matrix** | Real TCP `ack_rtt` latency scatter plot in milliseconds with live `AVG` and `P99` stats. |
| **05 // Live Packet Inspector** | Filterable ring buffer (`250` latest frames, `SHOWING X / Y`) with HTML-escaped timestamp, src/dst IP (IPv4 & IPv6), protocol, port, length, decoded TCP flags, RTT, and info. |

Also includes an explicit **`SIM`** mode (with **`BURST`**) so you can preview the dashboard without live traffic, plus safe offline `.pcapng`/`.pcap` loading from `captures/`.

## Requirements

- Windows 10 or 11 (64-bit)
- **Python 3.10+** (standard library only — **no `pip install` required**)
- **Wireshark** with **TShark** and **Npcap** ticked during installation

TShark lookup order: `TSHARK_PATH` environment variable → `C:\Program Files\Wireshark\tshark.exe` → `tshark` on `PATH`.

## Quick Setup & Run (PowerShell)

```powershell
# 1. Verify Python, Wireshark/TShark, and folders
.\setup.ps1

# 2. Check and launch the server
.\setup.ps1 -Start
# (or simply: python server.py)
```

Open **http://127.0.0.1:8000**, pick your network adapter from the dropdown, and click **`START LIVE`**.

> **VPN / Cloudflare WARP tip:** If you use Cloudflare WARP (or another VPN tunnel), capturing `Wi-Fi` shows encrypted outer UDP tunnel frames (no TCP ACK RTT). Select **`CloudflareWARP`** (auto-selected when detected) to see inner `TCP`/`TLS`/`DNS` packets and real latency dots.

## Project Structure

```text
.
├── server.py          # Zero-dependency Python HTTP + TShark live bridge
├── index.html         # Standalone Monochrome FUI Canvas 2D dashboard
├── setup.ps1          # Windows PowerShell environment check & launcher
├── captures/
│   └── .gitkeep       # Drop saved .pcapng/.pcap files here (ignored by Git)
├── .gitignore         # Blocks real captures, caches, logs, and secrets
└── README.md
```

## How It Was Created

1. **Original Prototype:** Started from a standalone monochrome FUI HTML/Canvas prototype (`monochrome_fui_network_traffic_analyzer.html`) with simulated data.
2. **Bug Fixes & Optimization:**
   - Fixed white-on-white row hover contrast in the packet inspector.
   - Replaced inverted terrain hover math with screen-space nearest-point lookup matching the actual projection.
   - Unified peak clamping and auto-scaled evenly spaced Y-axis ticks to consistent `KBPS`/`MBPS` units.
   - Fixed `CLEAR` to reset all charts, counters, waveforms, terrain, and backend state.
   - Fixed stuck `READY` overlay (`[hidden] { display: none !important; }`) and refined contrast so peaks glow brightly over a visible neutral zero baseline.
   - Cached base terrain/jitter arrays and switched to a dirty-flag render loop (0% idle redraw CPU when paused).
   - Fixed cumulative histogram freezing by switching Packet Size Spectrogram (`03`) to a rolling 60-second window.
   - Fixed TCP flag ordering (`SYN-ACK`, `PSH-ACK`, `FIN-ACK`, `RST-ACK`) and removed the Tailwind Play CDN so zero external JS executes.
3. **Wireshark Integration:** Built `server.py` using Python's stdlib `ThreadingHTTPServer` + `subprocess` streaming `tshark -l -n -Q -T fields` into thread-safe rolling 60-second buckets, IPv4/IPv6 detection, local-IP direction inference, and live TCP `ack_rtt` extraction.
4. **Hardening:** Added strict localhost binding, CSRF protection, Host/Origin validation, CSP headers, interface allowlisting, and HTML escaping.

## Security & Privacy

- Bound strictly to **`127.0.0.1:8000`** (never exposed to your LAN or internet).
- Validates **`Host`** and **`Origin`** headers to block DNS rebinding and cross-origin requests.
- Requires a random per-startup **`X-NetLidar-Token`** CSRF header on all `/api/*` endpoints.
- Sends `Content-Security-Policy`, `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, and `Referrer-Policy: no-referrer`.
- Validates live capture interface names against the exact `tshark -D` allowlist (prevents flag injection).
- Locks `/api/load` strictly to `.pcapng`/`.pcap` files inside `captures/` (blocks path traversal).
- Escapes every rendered packet field via `escapeHtml()` to prevent XSS from untrusted network payloads.
- All live packet metadata stays **in memory only** — nothing is written to disk or sent outside localhost.

> Running this tool locally uses **zero AI tokens**. Only capture packets from your own computer or networks you are authorized to inspect.

## Limitations

- Wireshark sees **packets, not apps** — it shows addresses, ports, and protocols, not which program sent them.
- **HTTPS/TLS** traffic shows metadata only, not encrypted content.
- Outer VPN/WARP interfaces hide inner TCP handshakes (so RTT reads `0.0MS` unless capturing the tunnel interface).
- Peaks and counters are telemetry signals, not proof of an attack.

## Publishing to GitHub

### What to push
- `server.py`
- `index.html`
- `setup.ps1`
- `README.md`
- `.gitignore`
- `captures/.gitkeep`

### What NOT to push
- Any `.pcapng` / `.pcap` / `.cap` captures (already blocked by `.gitignore`).
- Personal notes, drafts, or prototype files you don't want public (review `Antigravity Zero-Guess Prompt Traffic Analyzer Dashboard.md` and `monochrome_fui_network_traffic_analyzer.html` before staging).

### Git commands (PowerShell)

```powershell
# Inside this project folder:
git init
git branch -M main

# Stage only the app files (review before committing)
git add server.py index.html setup.ps1 README.md .gitignore captures/.gitkeep
git status

git commit -m "Initial commit: NET.LIDAR live Wireshark dashboard"

# Create a new empty repository on GitHub (no README/gitignore), then:
git remote add origin https://github.com/<your-username>/<your-repo>.git
git push -u origin main
```
