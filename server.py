import atexit
from collections import Counter, deque
import csv
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import io
import json
import math
import os
from pathlib import Path
import secrets
import shutil
import signal
import socket
import subprocess
import threading
import time
from urllib.parse import parse_qs, urlparse

BASE_DIR = Path(__file__).resolve().parent
INDEX_FILE = BASE_DIR / "index.html"
CAPTURES_DIR = BASE_DIR / "captures"
DEFAULT_TSHARK = r"C:\Program Files\Wireshark\tshark.exe"
HOST = "127.0.0.1"
PORT = 8000
ALLOWED_HOSTS = {f"127.0.0.1:{PORT}", f"localhost:{PORT}"}
ALLOWED_ORIGINS = {f"http://127.0.0.1:{PORT}", f"http://localhost:{PORT}"}
MAX_BODY_BYTES = 4096
CSRF_TOKEN = secrets.token_urlsafe(24)

BANDS = ["TLS", "TCP", "UDP", "DNS", "SSH", "ICMP"]
MAX_PACKETS = 250
HISTORY_SECONDS = 60
HIST_BINS = 72
MAX_SCATTER = 160
MAX_PCAP_PACKETS = 50000

TSHARK_FIELDS = [
    "frame.time_epoch",
    "ip.src",
    "ip.dst",
    "ipv6.src",
    "ipv6.dst",
    "_ws.col.Protocol",
    "tcp.srcport",
    "tcp.dstport",
    "udp.srcport",
    "udp.dstport",
    "frame.len",
    "tcp.flags",
    "tcp.analysis.ack_rtt",
    "tcp.analysis.retransmission",
    "_ws.col.Info",
]


def find_tshark() -> str | None:
    env_path = os.environ.get("TSHARK_PATH", "").strip()
    if env_path:
        if os.path.isfile(env_path):
            return env_path
        found = shutil.which(env_path)
        if found:
            return found
    if os.path.isfile(DEFAULT_TSHARK):
        return DEFAULT_TSHARK
    return shutil.which("tshark")


def detect_local_ips() -> set[str]:
    ips: set[str] = {"127.0.0.1", "::1"}
    try:
        hostname = socket.gethostname()
        for info in socket.getaddrinfo(hostname, None):
            ip = info[4][0]
            if ip:
                ips.add(ip.split("%")[0])
    except OSError:
        pass
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.connect(("8.8.8.8", 80))
        ips.add(sock.getsockname()[0])
        sock.close()
    except OSError:
        pass
    return ips


def _first_val(raw: str) -> str:
    text = raw.strip()
    if not text:
        return ""
    return text.split(",")[0].strip()


def _first_int(raw: str) -> int | None:
    text = _first_val(raw)
    if not text:
        return None
    try:
        return int(text)
    except ValueError:
        return None


def _decode_tcp_flags(hex_str: str) -> str:
    text = _first_val(hex_str)
    if not text:
        return "---"
    try:
        val = int(text, 16) if text.lower().startswith("0x") else int(text)
    except ValueError:
        return text
    names = []
    if val & 0x02:
        names.append("SYN")
    if val & 0x08:
        names.append("PSH")
    if val & 0x01:
        names.append("FIN")
    if val & 0x04:
        names.append("RST")
    if val & 0x10:
        names.append("ACK")
    return "-".join(names) if names else "---"


def _classify_band(proto_raw: str, port: int | None) -> str:
    p = proto_raw.upper()
    if p in ("DNS", "MDNS", "LLMNR", "NBNS") or port in (53, 853):
        return "DNS"
    if p in ("SSH", "SSHV2") or port in (22, 2222):
        return "SSH"
    if p in ("ICMP", "ICMPV6"):
        return "ICMP"
    if "TLS" in p or "SSL" in p or p in ("HTTPS", "QUIC") or port in (443, 8443, 993, 465):
        return "TLS"
    if p in ("UDP", "NTP", "DHCP", "SSDP", "STUN", "WIREGUARD", "OPENVPN"):
        return "UDP"
    return "TCP"


def _build_tshark_cmd(tshark: str, live_iface: str | None = None, file_path: Path | None = None) -> list[str]:
    cmd = [tshark]
    if live_iface is not None:
        cmd.extend(["-i", live_iface, "-l", "-n", "-Q"])
    elif file_path is not None:
        cmd.extend(["-r", str(file_path), "-n", "-Q"])
    cmd.extend(["-T", "fields", "-E", "separator=,", "-E", "quote=d"])
    for field in TSHARK_FIELDS:
        cmd.extend(["-e", field])
    return cmd


class TelemetryStore:
    def __init__(self) -> None:
        self.lock = threading.Lock()
        self.tshark_path = find_tshark()
        self.local_ips = detect_local_ips()
        self.proc: subprocess.Popen | None = None
        self.reader_thread: threading.Thread | None = None
        self.stderr_thread: threading.Thread | None = None
        self.stop_event = threading.Event()
        self.seq = 0
        self.reset_state_locked()
        self.mode = "IDLE"
        self.iface = ""
        self.capturing = False
        self.error = ""

    def reset_state_locked(self) -> None:
        self.packets: deque[dict] = deque(maxlen=MAX_PACKETS)
        self.proto_counts: dict[str, int] = {b: 0 for b in BANDS}
        self.rtt_points: deque[dict] = deque(maxlen=MAX_SCATTER)
        self.buckets: dict[int, dict] = {}
        self.flow_seen: dict[tuple[str, str, str, int], float] = {}
        self.packets_total = 0
        self.syn_count = 0
        self.ack_count = 0
        self.rst_retrans = 0
        self.last_epoch = 0.0
        self.seq += 1

    def clear(self) -> None:
        with self.lock:
            self.reset_state_locked()

    def _get_bucket_locked(self, sec: int) -> dict:
        bucket = self.buckets.get(sec)
        if bucket is None:
            bucket = {
                "t": sec,
                "bytes": 0,
                "packets": 0,
                "in_bytes": 0,
                "out_bytes": 0,
                "bands": {b: 0 for b in BANDS},
                "bins": [0] * HIST_BINS,
            }
            self.buckets[sec] = bucket
            cutoff = sec - (HISTORY_SECONDS + 10)
            old_keys = [k for k in self.buckets if k < cutoff]
            for k in old_keys:
                del self.buckets[k]
        return bucket

    def _ingest_row_locked(self, row: list[str], use_wall_time: bool) -> bool:
        if len(row) < 15:
            return False
        src = _first_val(row[1]) or _first_val(row[3])
        dst = _first_val(row[2]) or _first_val(row[4])
        if not src or not dst:
            return False
        try:
            epoch = float(_first_val(row[0]))
            frame_len = int(_first_val(row[10]))
        except ValueError:
            return False

        proto_raw = row[5].strip() or "UNKNOWN"
        tcp_sport = _first_int(row[6])
        tcp_dport = _first_int(row[7])
        udp_sport = _first_int(row[8])
        udp_dport = _first_int(row[9])

        dport = tcp_dport if tcp_dport is not None else udp_dport
        sport = tcp_sport if tcp_sport is not None else udp_sport
        port = dport if dport is not None and dport > 0 else (sport or 0)
        band = _classify_band(proto_raw, dport if dport is not None else sport)
        flags = _decode_tcp_flags(row[11]) if (tcp_sport is not None or tcp_dport is not None) else "---"

        rtt_ms: float | None = None
        rtt_text = _first_val(row[12])
        if rtt_text:
            try:
                rtt_ms = round(float(rtt_text) * 1000.0, 2)
            except ValueError:
                rtt_ms = None

        is_retrans = bool(row[13].strip())
        info = row[14].strip()[:140]

        now_epoch = time.time() if use_wall_time else epoch
        sec = int(math.floor(epoch))
        self.last_epoch = max(self.last_epoch, epoch)

        is_inbound = dst in self.local_ips and src not in self.local_ips
        is_outbound = src in self.local_ips and dst not in self.local_ips
        if not is_inbound and not is_outbound:
            is_inbound = frame_len % 2 == 0
            is_outbound = not is_inbound

        bucket = self._get_bucket_locked(sec)
        bucket["bytes"] += frame_len
        bucket["packets"] += 1
        bucket["bands"][band] += frame_len
        if is_inbound:
            bucket["in_bytes"] += frame_len
        else:
            bucket["out_bytes"] += frame_len

        self.proto_counts[band] = self.proto_counts.get(band, 0) + 1
        self.packets_total += 1

        if "SYN" in flags and "ACK" not in flags:
            self.syn_count += 1
        elif "ACK" in flags:
            self.ack_count += 1
        if "RST" in flags or is_retrans:
            self.rst_retrans += 1

        # 72-bin rolling packet size histogram (64B..1500B)
        clamped = max(64, min(1500, frame_len))
        bin_idx = min(HIST_BINS - 1, int(((clamped - 64) / (1500 - 64)) * HIST_BINS))
        bucket["bins"][bin_idx] += 1

        if rtt_ms is not None and 0 <= rtt_ms <= 5000:
            self.rtt_points.append({"t": epoch, "rtt": rtt_ms})

        flow_key = (src, dst, band, port)
        self.flow_seen[flow_key] = now_epoch
        if len(self.flow_seen) > 4000:
            cutoff = now_epoch - HISTORY_SECONDS
            self.flow_seen = {k: v for k, v in self.flow_seen.items() if v >= cutoff}

        ts_struct = time.gmtime(epoch)
        ms = int((epoch - math.floor(epoch)) * 1000)
        ts_str = time.strftime("%H:%M:%S", ts_struct) + f".{ms:03d}"

        self.packets.appendleft(
            {
                "ts": ts_str,
                "src": src,
                "dst": dst,
                "proto": proto_raw,
                "band": band,
                "port": port,
                "len": frame_len,
                "flags": flags,
                "rtt": rtt_ms,
                "info": info,
            }
        )
        return True

    def list_interfaces(self) -> list[dict]:
        tshark = find_tshark()
        if not tshark:
            return []
        self.tshark_path = tshark
        res = subprocess.run(
            [tshark, "-D"],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=10,
            check=False,
        )
        items = []
        for line in res.stdout.splitlines():
            line = line.strip()
            if not line or ". " not in line:
                continue
            idx, rest = line.split(". ", 1)
            device = rest.split(" (", 1)[0].strip()
            label = rest
            if " (" in rest and rest.endswith(")"):
                label = rest.split(" (", 1)[1][:-1]
            items.append({"id": idx.strip(), "device": device, "label": label})
        return items

    def stop_capture(self) -> None:
        self.stop_event.set()
        proc = None
        with self.lock:
            proc = self.proc
            self.proc = None
            self.capturing = False
            if self.mode == "LIVE":
                self.mode = "PAUSED"
        if proc is not None and proc.poll() is None:
            try:
                proc.terminate()
                proc.wait(timeout=3)
            except Exception:
                try:
                    proc.kill()
                except Exception:
                    pass

    def start_live(self, iface: str) -> dict:
        tshark = find_tshark()
        if not tshark:
            with self.lock:
                self.error = "TShark not found. Install Wireshark with TShark enabled."
                self.mode = "ERROR"
            return self.status()

        # Validate interface against TShark's actual list (prevents flag injection)
        allowed_ifaces = {item["device"] for item in self.list_interfaces()}
        if iface not in allowed_ifaces:
            with self.lock:
                self.error = "Invalid capture interface selected."
                self.mode = "ERROR"
            return self.status()

        self.stop_capture()
        self.stop_event = threading.Event()
        with self.lock:
            self.tshark_path = tshark
            self.local_ips = detect_local_ips()
            self.reset_state_locked()
            self.mode = "LIVE"
            self.iface = iface
            self.capturing = True
            self.error = ""

        cmd = _build_tshark_cmd(tshark, live_iface=iface)
        try:
            proc = subprocess.Popen(
                cmd,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                encoding="utf-8",
                errors="replace",
                bufsize=1,
            )
        except OSError as exc:
            with self.lock:
                self.capturing = False
                self.mode = "ERROR"
                self.error = f"Failed to start TShark: {exc}"
            return self.status()

        with self.lock:
            self.proc = proc

        def _read_stdout() -> None:
            assert proc.stdout is not None
            try:
                for line in proc.stdout:
                    if self.stop_event.is_set():
                        break
                    line = line.strip()
                    if not line:
                        continue
                    try:
                        row = next(csv.reader(io.StringIO(line)))
                    except (StopIteration, csv.Error):
                        continue
                    with self.lock:
                        if self._ingest_row_locked(row, use_wall_time=True):
                            self.seq += 1
            finally:
                rc = proc.poll()
                if not self.stop_event.is_set() and rc is not None and rc != 0:
                    with self.lock:
                        self.capturing = False
                        self.mode = "ERROR"
                        if not self.error:
                            self.error = f"TShark stopped (exit {rc}). Check interface/Npcap permissions."

        def _read_stderr() -> None:
            assert proc.stderr is not None
            lines = []
            for line in proc.stderr:
                text = line.strip()
                if not text or "Permission denied" in text and "AppData\\Roaming\\Wireshark" in text:
                    continue
                if text.startswith("Capturing on "):
                    continue
                lines.append(text)
                if len(lines) > 5:
                    lines.pop(0)
            if lines and not self.stop_event.is_set():
                with self.lock:
                    if proc.poll() not in (None, 0):
                        self.error = lines[-1][:200]

        self.reader_thread = threading.Thread(target=_read_stdout, daemon=True)
        self.stderr_thread = threading.Thread(target=_read_stderr, daemon=True)
        self.reader_thread.start()
        self.stderr_thread.start()
        return self.status()

    def load_file(self, filename: str) -> dict:
        if "/" in filename or "\\" in filename or ".." in filename:
            raise ValueError("Invalid capture filename.")
        target = (CAPTURES_DIR / filename).resolve()
        if target.parent != CAPTURES_DIR.resolve() or target.suffix.lower() not in (".pcapng", ".pcap") or not target.is_file():
            raise FileNotFoundError(f"Capture not found: {filename}")

        tshark = find_tshark()
        if not tshark:
            raise RuntimeError("TShark not found.")

        self.stop_capture()
        cmd = _build_tshark_cmd(tshark, file_path=target)
        proc = subprocess.Popen(
            cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
            errors="replace",
        )
        assert proc.stdout is not None
        with self.lock:
            self.reset_state_locked()
            self.mode = "PCAP"
            self.iface = filename
            self.capturing = False
            self.error = ""
            count = 0
            try:
                reader = csv.reader(proc.stdout)
                for row in reader:
                    if count >= MAX_PCAP_PACKETS:
                        break
                    if self._ingest_row_locked(row, use_wall_time=False):
                        count += 1
            finally:
                if proc.poll() is None:
                    proc.terminate()
                proc.wait(timeout=5)
            self.seq += 1
        return self.status()

    def status(self) -> dict:
        with self.lock:
            return {
                "tshark_found": bool(self.tshark_path),
                "tshark_path": self.tshark_path or "",
                "mode": self.mode,
                "iface": self.iface,
                "capturing": self.capturing,
                "local_ips": sorted(self.local_ips),
                "error": self.error,
                "packets_total": self.packets_total,
                "seq": self.seq,
            }

    def snapshot(self) -> dict:
        with self.lock:
            anchor = int(math.floor(time.time())) if self.mode == "LIVE" else int(math.floor(self.last_epoch or time.time()))
            history = []
            rolling_bins = [0] * HIST_BINS
            for offset in range(HISTORY_SECONDS - 1, -1, -1):
                sec = anchor - offset
                b = self.buckets.get(sec)
                if b:
                    for bi, cnt in enumerate(b["bins"]):
                        rolling_bins[bi] += cnt
                    history.append(
                        {
                            "t": sec,
                            "bytes": b["bytes"],
                            "packets": b["packets"],
                            "in_bytes": b["in_bytes"],
                            "out_bytes": b["out_bytes"],
                            "bands": b["bands"],
                        }
                    )
                else:
                    history.append(
                        {
                            "t": sec,
                            "bytes": 0,
                            "packets": 0,
                            "in_bytes": 0,
                            "out_bytes": 0,
                            "bands": {k: 0 for k in BANDS},
                        }
                    )

            recent = history[-1] if history else {"bytes": 0, "packets": 0, "in_bytes": 0, "out_bytes": 0}
            prev = history[-2] if len(history) >= 2 else recent
            # Use last completed second when live to avoid half-second jitter
            cur = prev if (self.mode == "LIVE" and recent["packets"] == 0) else recent
            pps = cur["packets"]
            mbps = round((cur["bytes"] * 8.0) / 1_000_000.0, 3)
            peak_mbps = round(max((h["bytes"] * 8.0) / 1_000_000.0 for h in history), 3) if history else 0.0
            in_bps = cur["in_bytes"] * 8.0
            out_bps = cur["out_bytes"] * 8.0
            net_delta_kbs = round((cur["in_bytes"] - cur["out_bytes"]) / 1024.0, 1)

            cutoff = (time.time() if self.mode == "LIVE" else (self.last_epoch or 0.0)) - HISTORY_SECONDS
            active_flows = sum(1 for ts in self.flow_seen.values() if ts >= cutoff)

            total_proto = sum(self.proto_counts.values()) or 1
            entropy = 0.0
            for c in self.proto_counts.values():
                if c > 0:
                    p = c / total_proto
                    entropy -= p * math.log2(p)
            norm_entropy = round(entropy / math.log2(len(BANDS)), 2) if self.packets_total > 0 else 0.0
            syn_ack_ratio = round(self.syn_count / max(1, self.ack_count), 2) if self.packets_total > 0 else 0.0

            return {
                "seq": self.seq,
                "mode": self.mode,
                "iface": self.iface,
                "capturing": self.capturing,
                "tshark_found": bool(self.tshark_path),
                "error": self.error,
                "packets_total": self.packets_total,
                "pps": pps,
                "mbps": mbps,
                "peak_mbps": peak_mbps,
                "flows": active_flows,
                "rst_retrans": self.rst_retrans,
                "syn_ack_ratio": syn_ack_ratio,
                "entropy": norm_entropy,
                "in_bps": in_bps,
                "out_bps": out_bps,
                "net_delta_kbs": net_delta_kbs,
                "proto_counts": dict(self.proto_counts),
                "history": history,
                "hist_bins": rolling_bins,
                "rtt_points": list(self.rtt_points),
                "packets": list(self.packets),
            }


store = TelemetryStore()
atexit.register(store.stop_capture)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, format: str, *args) -> None:
        return

    def _add_security_headers(self) -> None:
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header(
            "Content-Security-Policy",
            "default-src 'self'; script-src 'self' 'unsafe-inline'; "
            "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; "
            "font-src https://fonts.gstatic.com; img-src 'self' data:; "
            "connect-src 'self'; frame-ancestors 'none'; base-uri 'none'",
        )

    def _check_host(self) -> bool:
        host = (self.headers.get("Host") or "").strip().lower()
        if host not in ALLOWED_HOSTS:
            self._send_json({"error": "Forbidden host header."}, status=403)
            return False
        return True

    def _check_api_auth(self) -> bool:
        if not self._check_host():
            return False
        origin = (self.headers.get("Origin") or "").strip().lower()
        if origin and origin not in ALLOWED_ORIGINS:
            self._send_json({"error": "Cross-origin request denied."}, status=403)
            return False
        token = self.headers.get("X-NetLidar-Token") or ""
        if not secrets.compare_digest(token, CSRF_TOKEN):
            self._send_json({"error": "Invalid or missing session token. Reload the page."}, status=403)
            return False
        return True

    def _send_json(self, payload: object, status: int = 200) -> None:
        data = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Cache-Control", "no-store")
        self._add_security_headers()
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _read_json_body(self) -> dict:
        length = int(self.headers.get("Content-Length", "0") or 0)
        if length < 0 or length > MAX_BODY_BYTES:
            raise ValueError("Request body too large.")
        if length == 0:
            return {}
        raw = self.rfile.read(length)
        return json.loads(raw.decode("utf-8"))

    def do_GET(self) -> None:
        parsed = urlparse(self.path)
        path = parsed.path

        if path == "/favicon.ico":
            self.send_response(204)
            self.end_headers()
            return
        if not self._check_host():
            return
        if path == "/" or path == "/index.html":
            html = INDEX_FILE.read_text(encoding="utf-8").replace("__NETLIDAR_TOKEN__", CSRF_TOKEN)
            data = html.encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Cache-Control", "no-store")
            self._add_security_headers()
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)
            return
        if path.startswith("/api/"):
            if not self._check_api_auth():
                return
        if path == "/api/status":
            self._send_json(store.status())
            return
        if path == "/api/interfaces":
            try:
                self._send_json(store.list_interfaces())
            except Exception as exc:
                self._send_json({"error": str(exc)}, status=500)
            return
        if path == "/api/captures":
            CAPTURES_DIR.mkdir(parents=True, exist_ok=True)
            files = sorted(
                p.name for p in CAPTURES_DIR.iterdir()
                if p.is_file() and p.suffix.lower() in (".pcapng", ".pcap")
            )
            self._send_json(files)
            return
        if path == "/api/telemetry":
            self._send_json(store.snapshot())
            return
        self._send_json({"error": "Not found"}, status=404)

    def do_POST(self) -> None:
        if not self._check_api_auth():
            return
        parsed = urlparse(self.path)
        path = parsed.path
        try:
            body = self._read_json_body()
        except Exception:
            self._send_json({"error": "Invalid JSON body"}, status=400)
            return

        if path == "/api/capture/start":
            iface = str(body.get("iface", "")).strip()
            if not iface:
                self._send_json({"error": "Interface is required."}, status=400)
                return
            self._send_json(store.start_live(iface))
            return
        if path == "/api/capture/stop":
            store.stop_capture()
            self._send_json(store.status())
            return
        if path == "/api/clear":
            store.clear()
            self._send_json({"ok": True})
            return
        if path == "/api/load":
            name = str(body.get("name", "")).strip()
            if not name:
                self._send_json({"error": "Filename is required."}, status=400)
                return
            try:
                self._send_json(store.load_file(name))
            except ValueError as exc:
                self._send_json({"error": str(exc)}, status=400)
            except FileNotFoundError as exc:
                self._send_json({"error": str(exc)}, status=404)
            except Exception as exc:
                self._send_json({"error": str(exc)}, status=500)
            return
        self._send_json({"error": "Not found"}, status=404)


def main() -> None:
    CAPTURES_DIR.mkdir(parents=True, exist_ok=True)
    server = ThreadingHTTPServer((HOST, PORT), Handler)

    def _shutdown(_sig, _frame) -> None:
        store.stop_capture()
        raise SystemExit(0)

    signal.signal(signal.SIGINT, _shutdown)
    signal.signal(signal.SIGTERM, _shutdown)
    print(f"NET.LIDAR running at http://{HOST}:{PORT} (TShark: {store.tshark_path or 'NOT FOUND'})", flush=True)
    try:
        server.serve_forever()
    finally:
        store.stop_capture()
        server.server_close()


if __name__ == "__main__":
    main()
