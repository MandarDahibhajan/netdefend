"""
raspberry_pi_client.py

Purpose:
- Runs on any machine (Raspberry Pi, Windows, Linux).
- Simulates or captures network packets.
- Detects suspicious activity (port scans, SYN floods, repeated failed logins).
- Sends detected events to the NetDefend backend via HTTP POST.

Usage:
- Simulate (default): 
    python raspberry_pi_client.py --mode simulate --backend http://127.0.0.1:5000/ingest
- Live sniff (requires scapy & admin privileges):
    python raspberry_pi_client.py --mode live --backend http://127.0.0.1:5000/ingest
"""

import argparse
import time
import json
import random
import threading
from collections import defaultdict, deque
from datetime import datetime, timezone

# ---------- Optional imports ----------
try:
    import importlib
    scapy_all = importlib.import_module("scapy.all")
    sniff = scapy_all.sniff
    TCP = scapy_all.TCP
    IP = scapy_all.IP
    Raw = scapy_all.Raw
    SCAPY_AVAILABLE = True
except Exception:
    SCAPY_AVAILABLE = False

try:
    import requests
except Exception:
    requests = None

# ---------- Config ----------
DEFAULT_BACKEND = None
POST_TIMEOUT = 5
SIMULATE_INTERVAL = 2.0
PORT_SCAN_WINDOW = 10.0
SYN_FLOOD_WINDOW = 5.0
PORT_SCAN_THRESHOLD = 10
SYN_FLOOD_THRESHOLD = 50
FAILED_LOGIN_THRESHOLD = 5

# ---------- State ----------
recent_ports_by_src = defaultdict(lambda: deque())
syn_count_by_src = defaultdict(lambda: deque())
failed_login_by_src = defaultdict(lambda: deque())
lock = threading.Lock()


# ---------- Utility ----------
def now_iso():
    return datetime.now(timezone.utc).isoformat()


def post_event(backend_url, payload):
    """Send data to backend or print if no backend."""
    if not backend_url:
        print("[raspi-client] Event (no backend):", json.dumps(payload))
        return

    if requests is None:
        print("[raspi-client] requests missing. Would POST to", backend_url)
        print(json.dumps(payload, indent=2))
        return

    try:
        resp = requests.post(backend_url, json=payload, timeout=POST_TIMEOUT)
        if resp.status_code >= 400:
            print(f"[raspi-client] Backend error {resp.status_code}: {resp.text}")
    except Exception as e:
        print(f"[raspi-client] Failed to send to backend: {e}")


def report_suspicious(backend_url, kind, details):
    payload = {
        "source": "raspberry_pi_client",
        "timestamp": now_iso(),
        "type": kind,
        "details": details
    }
    post_event(backend_url, payload)


# ---------- Heuristic detectors ----------
def register_port_access(src_ip, dst_port, backend_url=None):
    t = time.time()
    dq = recent_ports_by_src[src_ip]
    dq.append((t, dst_port))
    while dq and dq[0][0] < t - PORT_SCAN_WINDOW:
        dq.popleft()
    distinct_ports = {p for (_, p) in dq}
    if len(distinct_ports) >= PORT_SCAN_THRESHOLD:
        details = {
            "src_ip": src_ip,
            "distinct_ports": list(sorted(distinct_ports))[:50],
            "window_seconds": PORT_SCAN_WINDOW,
            "message": f"Port scan detected: {len(distinct_ports)} distinct ports in {PORT_SCAN_WINDOW}s"
        }
        report_suspicious(backend_url, "port_scan", details)
        dq.clear()


def register_syn_packet(src_ip, backend_url=None):
    t = time.time()
    dq = syn_count_by_src[src_ip]
    dq.append(t)
    while dq and dq[0] < t - SYN_FLOOD_WINDOW:
        dq.popleft()
    if len(dq) >= SYN_FLOOD_THRESHOLD:
        details = {
            "src_ip": src_ip,
            "syn_count": len(dq),
            "window_seconds": SYN_FLOOD_WINDOW,
            "message": f"Possible SYN flood: {len(dq)} SYNs in {SYN_FLOOD_WINDOW}s"
        }
        report_suspicious(backend_url, "syn_flood", details)
        dq.clear()


def register_failed_login(src_ip, backend_url=None):
    t = time.time()
    dq = failed_login_by_src[src_ip]
    dq.append(t)
    while dq and dq[0] < t - PORT_SCAN_WINDOW:
        dq.popleft()
    if len(dq) >= FAILED_LOGIN_THRESHOLD:
        details = {
            "src_ip": src_ip,
            "failed_attempts": len(dq),
            "window_seconds": PORT_SCAN_WINDOW,
            "message": f"Multiple failed login attempts: {len(dq)} in {PORT_SCAN_WINDOW}s"
        }
        report_suspicious(backend_url, "failed_login_bruteforce", details)
        dq.clear()


# ---------------- Packet handling (moved before live sniff) ----------------
def process_packet(packet, backend_url=None):
    """
    Minimal packet inspection. If scapy is present, packets are scapy packets.
    This function extracts:

    - src_ip, dst_ip, src_port, dst_port, flags (for TCP)
    - raw payload (if any) to heuristically detect 'failed login' strings
    """
    try:
        if not SCAPY_AVAILABLE or not packet.haslayer(IP):
            return

        ip = packet[IP]
        src = ip.src
        dst = ip.dst

        if packet.haslayer(TCP):
            tcp = packet[TCP]
            sport = int(tcp.sport)
            dport = int(tcp.dport)
            flags = tcp.flags

            register_port_access(src, dport, backend_url=backend_url)

            try:
                flag_str = str(flags)
            except Exception:
                flag_str = ""

            if "S" in flag_str and "A" not in flag_str:
                register_syn_packet(src, backend_url=backend_url)

            if packet.haslayer(Raw):
                payload = bytes(packet[Raw].load)
                try:
                    text = payload.decode(errors='ignore').lower()
                    if any(k in text for k in ["invalid", "failed", "password", "authentication failure", "auth failed"]):
                        register_failed_login(src, backend_url=backend_url)
                except Exception:
                    pass
    except Exception as e:
        print("[raspi-client] Error processing packet:", e)


# ---------- Simulation mode ----------
def simulate_traffic_loop(backend_url=None, interval=SIMULATE_INTERVAL):
    """Simulate normal and suspicious traffic every few seconds."""
    src_ips = [f"192.168.1.{i}" for i in range(100, 111)]
    target_ports = [22, 80, 443, 21, 23, 3389] + list(range(1000, 1010))

    print("[raspi-client] Starting simulated traffic. Press Ctrl+C to stop.")
    try:
        while True:
            roll = random.random()
            if roll < 0.7:
                # normal packet
                src = random.choice(src_ips)
                port = random.choice(target_ports)
                print(f"[raspi-client] Normal traffic: {src}:{port}")
                register_port_access(src, port, backend_url=backend_url)
            elif roll < 0.85:
                # port scan
                src = f"10.0.0.{random.randint(2, 20)}"
                print(f"[raspi-client] Simulating port scan from {src}")
                ports = random.sample(range(1, 1024), k=random.randint(12, 20))
                for p in ports:
                    register_port_access(src, p, backend_url=backend_url)
                    time.sleep(0.01)
            elif roll < 0.95:
                # SYN flood
                src = f"203.0.113.{random.randint(1, 50)}"
                print(f"[raspi-client] Simulating SYN flood from {src}")
                for _ in range(random.randint(60, 120)):
                    register_syn_packet(src, backend_url=backend_url)
                    time.sleep(0.01)
            else:
                # failed logins
                src = f"198.51.100.{random.randint(1, 50)}"
                print(f"[raspi-client] Simulating failed logins from {src}")
                for _ in range(random.randint(6, 12)):
                    register_failed_login(src, backend_url=backend_url)
                    time.sleep(0.05)

            time.sleep(interval)
    except KeyboardInterrupt:
        print("[raspi-client] Simulation stopped by user.")


# ---------- Interface Auto-detect (Windows) ----------
def auto_select_windows_iface():
    try:
        from scapy.all import get_windows_if_list
        ifaces = get_windows_if_list()
        for i in ifaces:
            name = i.get("name", "")
            desc = i.get("description", "").lower()
            if "loopback" not in name.lower() and "loopback" not in desc:
                return name
        return ifaces[0]["name"] if ifaces else None
    except Exception as e:
        print("[raspi-client] Failed to auto-select iface:", e)
        return None


# ---------- Live sniff ----------
def start_live_sniff(iface, backend_url=None, timeout=None):
    if not SCAPY_AVAILABLE:
        print("[raspi-client] Scapy not installed. Install scapy or use simulate mode.")
        return

    def _callback(pkt):
        try:
            process_packet(pkt, backend_url=backend_url)
        except Exception as e:
            print("[raspi-client] Packet callback error:", e)

    print(f"[raspi-client] Starting live sniff on interface {iface}. Press Ctrl+C to stop.")
    try:
        sniff(iface=iface, prn=_callback, store=False, timeout=timeout)
    except Exception as e:
        print("[raspi-client] Live sniff failed:", e)
        print("[raspi-client] Falling back to simulate mode.")
        simulate_traffic_loop(backend_url=backend_url)


# ---------- Main ----------
def main():
    parser = argparse.ArgumentParser(description="NetDefend Raspberry Pi client (live or simulated).")
    parser.add_argument("--mode", choices=["live", "simulate"], default="simulate",
                        help="Run in live sniff mode (requires scapy/root) or simulate mode.")
    parser.add_argument("--iface", default=None, help="Interface for live sniffing.")
    parser.add_argument("--backend", default=DEFAULT_BACKEND,
                        help="Backend endpoint to POST events to. If omitted, events are printed.")
    parser.add_argument("--interval", type=float, default=SIMULATE_INTERVAL, help="Interval between simulated bursts.")
    args = parser.parse_args()

    backend = args.backend
    print("[raspi-client] Backend configured:", backend or "(none)")

    if args.mode == "live":
        if not SCAPY_AVAILABLE:
            print("[raspi-client] scapy not available — falling back to simulate mode.")
            simulate_traffic_loop(backend_url=backend, interval=args.interval)
        else:
            iface = args.iface or auto_select_windows_iface()
            start_live_sniff(iface=iface, backend_url=backend)
    else:
        simulate_traffic_loop(backend_url=backend, interval=args.interval)


if __name__ == "__main__":
    main()
