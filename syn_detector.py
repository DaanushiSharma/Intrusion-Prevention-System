from scapy.all import *
from collections import defaultdict
import time
import os
import threading

# Configuration
SYN_THRESHOLD = 50  # Max SYN packets per window
TIME_WINDOW = 10    # Time window in seconds

# Track SYN counts per IP
syn_counts = defaultdict(int)
last_reset = time.time()
console_lock = threading.Lock()

def log_alert(msg):
    """Log alerts to file"""
    with open("ips_logs.txt", "a") as f:
        f.write(f"[{time.ctime()}] {msg}\n")

def block_attacker(ip):
    """Block attacker IP via iptables"""
    os.system(f"sudo iptables -A INPUT -s {ip} -j DROP")
    log_alert(f"Blocked IP: {ip}")

def detect_syn_flood(pkt):
    global last_reset
    # Check if it's a SYN packet
    if TCP in pkt and pkt[TCP].flags == 'S':
        src_ip = pkt[IP].src
        current_time = time.time()
        # Reset counts every TIME_WINDOW seconds
        if current_time - last_reset > TIME_WINDOW:
            syn_counts.clear()
            last_reset = current_time
        # Increment count for this IP
        syn_counts[src_ip] += 1
        # Check if threshold exceeded
        if syn_counts[src_ip] == SYN_THRESHOLD:  # Alert exactly at threshold
            with console_lock:
                alert = f"SYN Flood: {src_ip} ({syn_counts[src_ip]} packets in {TIME_WINDOW}s)"
                print(f"🚨 {alert}")
                log_alert(alert)
                block_attacker(src_ip)

def start_syn_monitor():
    print("[*] Starting SYN Flood Detector...")
    print(f"[*] Monitoring threshold: {SYN_THRESHOLD} SYN packets per {TIME_WINDOW} seconds")
    sniff(filter="tcp", prn=detect_syn_flood, store=0)

# For testing directly
if __name__ == "__main__":
    start_syn_monitor()
