from scapy.all import *
import time
import os

# Configuration (verified from your output)
SAFE_ARP = {
    "10.121.173.113": "62:19:82:78:f7:f7"  # Your hotspot's REAL IP/MAC
}

def log_alert(msg):
    with open("ips_logs.txt", "a") as f:
        f.write(f"[{time.ctime()}] {msg}\n")

def block_attacker(mac):
    os.system(f"sudo iptables -A INPUT -m mac --mac-source {mac} -j DROP")
    log_alert(f"Blocked MAC: {mac}")

def detect_spoof(pkt):
    if ARP in pkt and pkt[ARP].op == 2:  # Only check ARP replies
        src_ip = pkt[ARP].psrc
        src_mac = pkt[ARP].hwsrc
        
        if src_ip in SAFE_ARP and SAFE_ARP[src_ip] != src_mac:
            alert = f"ARP Spoof: {src_ip} fake MAC {src_mac}"
            print(alert)
            log_alert(alert)
            block_attacker(src_mac)

print("[*] Starting ARP Spoof Detector (Ctrl+C to stop)...")
sniff(filter="arp", prn=detect_spoof, store=0)
