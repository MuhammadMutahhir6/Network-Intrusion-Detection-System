from fastapi import FastAPI, WebSocket
from scapy.all import sniff, IP, TCP, UDP, DNS, Raw
import asyncio
import threading
from datetime import datetime
import json
from collections import defaultdict, deque

app = FastAPI()
clients = []

# =========================
# GLOBAL STATE
# =========================
packets_count = 0
alerts_count = 0
packet_rate = 0
packet_times = deque(maxlen=100)

# Detection trackers
port_scan_tracker = defaultdict(list)
failed_auth_tracker = defaultdict(list)
syn_tracker = defaultdict(int)
connection_tracker = defaultdict(int)
dns_query_tracker = defaultdict(list)

# =========================
# EVENT LOOP STORAGE
# =========================
loop = None  # Will store main asyncio loop

# =========================
# WEBSOCKET HANDLING
# =========================
@app.websocket("/ws")
async def websocket_endpoint(websocket: WebSocket):
    await websocket.accept()
    clients.append(websocket)
    try:
        while True:
            await asyncio.sleep(1)
    except:
        clients.remove(websocket)

async def broadcast(message):
    dead_clients = []
    for client in clients:
        try:
            await client.send_text(json.dumps(message))
        except:
            dead_clients.append(client)
    for dc in dead_clients:
        clients.remove(dc)

# =========================
# ALERT SENDER
# =========================
def send_alert(ip, attack_type, severity, message):
    global alerts_count
    alerts_count += 1

    alert = {
        "type": "alert",
        "data": {
            "timestamp": datetime.now().strftime("%H:%M:%S"),
            "src_ip": ip,
            "attack_type": attack_type,
            "severity": severity,
            "message": message
        }
    }

    # Thread-safe broadcast
    asyncio.run_coroutine_threadsafe(broadcast(alert), loop)

# =========================
# DETECTION LOGIC
# =========================
def detect_threats(packet):
    global packets_count

    if not packet.haslayer(IP):
        return

    ip = packet[IP].src
    now = datetime.now()

    # Track packet rate
    packet_times.append(now.timestamp())
    packets_count += 1

    # -------------------------
    # 1. Port Scan Detection
    # -------------------------
    if packet.haslayer(TCP):
        port = packet[TCP].dport
        port_scan_tracker[ip].append((port, now))
        recent_ports = [p for p, t in port_scan_tracker[ip] if (now - t).seconds < 2]
        if len(set(recent_ports)) > 10:
            send_alert(ip, "Port Scan Detected", "HIGH", "Multiple ports accessed in short time")

    # -------------------------
    # 2. SYN Flood Detection
    # -------------------------
    if packet.haslayer(TCP) and packet[TCP].flags == "S":
        syn_tracker[ip] += 1
        if syn_tracker[ip] > 50:
            send_alert(ip, "SYN Flood Attempt", "HIGH", "High number of SYN packets detected")

    # -------------------------
    # 3. Brute Force Detection
    # -------------------------
    if packet.haslayer(TCP):
        connection_tracker[ip] += 1
        if connection_tracker[ip] > 30:
            send_alert(ip, "Brute Force Attack", "HIGH", "Repeated connection attempts detected")

    # -------------------------
    # 4. Failed Authentication Spike
    # -------------------------
    if packet.haslayer(TCP) and packet[TCP].dport in [21, 22, 23, 25]:
        failed_auth_tracker[ip].append(now)
        recent_attempts = [t for t in failed_auth_tracker[ip] if (now - t).seconds < 5]
        if len(recent_attempts) > 10:
            send_alert(ip, "Failed Authentication Spike", "MEDIUM", "Multiple failed login attempts")

    # -------------------------
    # 5. DNS Tunneling Detection
    # -------------------------
    if packet.haslayer(DNS):
        query = str(packet[DNS].qd.qname)
        dns_query_tracker[ip].append(query)
        if len(query) > 50:
            send_alert(ip, "DNS Tunneling Suspected", "HIGH", "Unusually long DNS query detected")

    # -------------------------
    # 6. Suspicious DNS Query
    # -------------------------
    if packet.haslayer(DNS):
        query = str(packet[DNS].qd.qname)
        if any(x in query for x in ["xyz", "abc", "test", "malware"]):
            send_alert(ip, "Suspicious DNS Query", "LOW", "Suspicious domain pattern detected")

    # -------------------------
    # 7. Unencrypted Data Transfer
    # -------------------------
    if packet.haslayer(TCP) and packet[TCP].dport in [80, 21]:
        send_alert(ip, "Unencrypted Data Transfer", "LOW", "Sensitive data may be transmitted without encryption")

    # -------------------------
    # 8. Malware Signature Match
    # -------------------------
    if packet.haslayer(Raw):
        payload = str(packet[Raw].load)
        signatures = ["malware", "virus", "trojan", "exploit"]
        if any(sig in payload.lower() for sig in signatures):
            send_alert(ip, "Malware Signature Match", "HIGH", "Known malicious pattern found in payload")

# =========================
# PACKET PROCESSOR
# =========================
def process_packet(packet):
    detect_threats(packet)

    if packet.haslayer(IP):
        pkt_data = {
            "type": "packet",
            "data": {
                "timestamp": datetime.now().strftime("%H:%M:%S"),
                "src_ip": packet[IP].src,
                "dst_ip": packet[IP].dst,
                "port": packet[TCP].dport if packet.haslayer(TCP) else 0,
                "protocol": "TCP" if packet.haslayer(TCP) else "UDP"
            }
        }
        # Thread-safe broadcast
        asyncio.run_coroutine_threadsafe(broadcast(pkt_data), loop)

# =========================
# STATS SENDER
# =========================
async def stats_loop():
    global packet_rate
    while True:
        await asyncio.sleep(1)
        packet_rate = len(packet_times)
        stats = {
            "type": "stats",
            "data": {
                "total_packets": packets_count,
                "packets_per_second": packet_rate,
                "total_alerts": alerts_count
            }
        }
        asyncio.run_coroutine_threadsafe(broadcast(stats), loop)

# =========================
# SNIFFING THREAD
# =========================
def start_sniffing():
    sniff(prn=process_packet, store=False)

# =========================
# STARTUP EVENT
# =========================
@app.on_event("startup")
def startup_event():
    global loop
    loop = asyncio.get_event_loop()
    threading.Thread(target=start_sniffing, daemon=True).start()
    asyncio.create_task(stats_loop())