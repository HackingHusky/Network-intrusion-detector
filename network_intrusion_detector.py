
#!/usr/bin/env python3
import time
from collections import defaultdict
from scapy.all import sniff, IP, TCP, DNS, DNSQR, ICMP

# ==============================
#   CONFIGURATION
# ==============================

THRESHOLD = 100        # DDoS threshold per IP
TIME_WINDOW = 5        # seconds

# Load IOC IPs
try:
    with open("iocs.txt", "r") as f:
        SUSPICIOUS_IPS = {line.strip() for line in f if line.strip()}
except FileNotFoundError:
    SUSPICIOUS_IPS = set()

# Known malicious domains
MALICIOUS_DOMAINS = {
    "malicious.com",
    "bad.example"
}

# Track DDoS bursts
request_counts = defaultdict(list)

# Track SYN scan attempts
syn_counts = defaultdict(int)

# Track ICMP sweep attempts
icmp_counts = defaultdict(int)

SCAN_THRESHOLD = 20   # Recon threshold


# ==============================
#   MODULE 1: DDoS Detection
# ==============================
def detect_ddos(pkt):
    if IP not in pkt:
        return

    ip_src = pkt[IP].src
    now = time.time()

    request_counts[ip_src].append(now)

    # Remove timestamps outside time window
    request_counts[ip_src] = [
        t for t in request_counts[ip_src]
        if now - t <= TIME_WINDOW
    ]

    if len(request_counts[ip_src]) > THRESHOLD:
        print(f"[{time.ctime()}] ⚠️ DDoS Alert: {ip_src} sent "
              f"{len(request_counts[ip_src])} packets in {TIME_WINDOW}s")


# ==============================
#   MODULE 2: IOC & XMAS Scan Detection
# ==============================
def detect_iocs_and_xmas(pkt):
    # IOC detection
    if IP in pkt:
        src = pkt[IP].src
        dst = pkt[IP].dst

        if src in SUSPICIOUS_IPS or dst in SUSPICIOUS_IPS:
            print(f"[{time.ctime()}] 🚨 IOC ALERT: {src} → {dst}")

    # XMAS scan detection
    if TCP in pkt:
        flags = pkt[TCP].flags

        # FIN + PSH + URG (0x01 + 0x08 + 0x20)
        if flags & 0x29 == 0x29:
            print(f"[{time.ctime()}] 🔥 XMAS SCAN from {pkt[IP].src}")


# ==============================
#   MODULE 3: Malicious DNS Detection
# ==============================
def detect_dns(pkt):
    if DNS in pkt and pkt[DNS].qr == 0:  # DNS query
        try:
            qname = pkt[DNSQR].qname.decode(errors="ignore").rstrip(".")
        except:
            return

        if qname in MALICIOUS_DOMAINS:
            print(f"[{time.ctime()}] 🚩 Malicious DNS Query: {qname} "
                  f"from {pkt[IP].src}")


# ==============================
#   MODULE 4: Recon Detection
# ==============================
def detect_recon(pkt):
    # SYN scan detection
    if TCP in pkt and pkt[TCP].flags == "S":
        ip_src = pkt[IP].src
        syn_counts[ip_src] += 1

        if syn_counts[ip_src] >= SCAN_THRESHOLD:
            print(f"[{time.ctime()}] 🔎 SYN SCAN detected from {ip_src} "
                  f"({syn_counts[ip_src]} SYN packets)")

    # ICMP ping sweep detection
    if ICMP in pkt and pkt[ICMP].type == 8:  # Echo-request
        ip_src = pkt[IP].src
        icmp_counts[ip_src] += 1

        if icmp_counts[ip_src] >= SCAN_THRESHOLD:
            print(f"[{time.ctime()}] 📡 ICMP Sweep detected from {ip_src} "
                  f"({icmp_counts[ip_src]} pings)")


# ==============================
#   MASTER CALLBACK
# ==============================
def packet_handler(pkt):
    detect_ddos(pkt)
    detect_iocs_and_xmas(pkt)
    detect_dns(pkt)
    detect_recon(pkt)


# ==============================
#   MAIN
# ==============================
if __name__ == "__main__":
    print("[*] Network Intrusion Detector Running…")
    print("[*] Press Ctrl+C to stop.\n")

    sniff(filter="ip", prn=packet_handler, store=False)
``
