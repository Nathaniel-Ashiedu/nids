from scapy.all import sniff, IP, TCP, UDP, ICMP, ARP
from collections import defaultdict
from datetime import datetime
from database import save_alert

# Your active Wi-Fi interface
INTERFACE = r"\Device\NPF_{44AB4A32-0AFD-4CBE-B8FE-DE09A095AA6E}"

# Thresholds for detection
SYN_FLOOD_THRESHOLD = 20      # SYN packets from one IP in a short window
PORT_SCAN_THRESHOLD = 10      # Different ports hit from one IP in a short window
ICMP_FLOOD_THRESHOLD = 15     # ICMP packets from one IP in a short window

# Tracking dictionaries
syn_tracker = defaultdict(list)
port_tracker = defaultdict(set)
icmp_tracker = defaultdict(list)
arp_table = {}

def get_now():
    return datetime.now()

def clean_old_entries(tracker, seconds=10):
    """Remove entries older than the time window."""
    now = get_now()
    for key in list(tracker.keys()):
        tracker[key] = [t for t in tracker[key] if (now - t).seconds < seconds]
        if not tracker[key]:
            del tracker[key]

def detect_syn_flood(packet):
    """Detect SYN flood: many SYN packets from one IP."""
    if packet.haslayer(TCP) and packet[TCP].flags == 'S':
        src_ip = packet[IP].src
        syn_tracker[src_ip].append(get_now())
        clean_old_entries(syn_tracker)

        if src_ip in syn_tracker and len(syn_tracker[src_ip]) > SYN_FLOOD_THRESHOLD:
            save_alert(
                alert_type="SYN_FLOOD",
                src_ip=src_ip,
                dst_ip=packet[IP].dst,
                details=f"{len(syn_tracker[src_ip])} SYN packets in 10 seconds"
            )
            print(f"[ALERT] SYN Flood detected from {src_ip}")
            syn_tracker[src_ip] = []  # reset after alert

def detect_port_scan(packet):
    """Detect port scan: one IP hitting many different ports."""
    if packet.haslayer(TCP) or packet.haslayer(UDP):
        src_ip = packet[IP].src
        dst_port = packet[TCP].dport if packet.haslayer(TCP) else packet[UDP].dport
        port_tracker[src_ip].add(dst_port)

        if len(port_tracker[src_ip]) > PORT_SCAN_THRESHOLD:
            save_alert(
                alert_type="PORT_SCAN",
                src_ip=src_ip,
                dst_ip=packet[IP].dst,
                details=f"Scanned {len(port_tracker[src_ip])} ports"
            )
            print(f"[ALERT] Port scan detected from {src_ip}")
            port_tracker[src_ip] = set()  # reset after alert

def detect_icmp_flood(packet):
    """Detect ICMP flood: many pings from one IP."""
    if packet.haslayer(ICMP):
        src_ip = packet[IP].src
        icmp_tracker[src_ip].append(get_now())
        clean_old_entries(icmp_tracker)

        if src_ip in icmp_tracker and len(icmp_tracker[src_ip]) > ICMP_FLOOD_THRESHOLD:
            save_alert(
                alert_type="ICMP_FLOOD",
                src_ip=src_ip,
                dst_ip=packet[IP].dst,
                details=f"{len(icmp_tracker[src_ip])} ICMP packets in 10 seconds"
            )
            print(f"[ALERT] ICMP Flood detected from {src_ip}")
            icmp_tracker[src_ip] = []  # reset after alert

def detect_arp_spoofing(packet):
    """Detect ARP spoofing: IP mapped to a different MAC than before."""
    if packet.haslayer(ARP) and packet[ARP].op == 2:  # ARP reply
        src_ip = packet[ARP].psrc
        src_mac = packet[ARP].hwsrc

        if src_ip in arp_table:
            if arp_table[src_ip] != src_mac:
                save_alert(
                    alert_type="ARP_SPOOF",
                    src_ip=src_ip,
                    dst_ip="N/A",
                    details=f"MAC changed from {arp_table[src_ip]} to {src_mac}"
                )
                print(f"[ALERT] ARP Spoofing detected! {src_ip} changed MAC to {src_mac}")
        arp_table[src_ip] = src_mac

def process_packet(packet):
    """Run all detection functions on each captured packet."""
    if packet.haslayer(IP):
        detect_syn_flood(packet)
        detect_port_scan(packet)
        detect_icmp_flood(packet)
    if packet.haslayer(ARP):
        detect_arp_spoofing(packet)

def start_sniffing():
    """Start capturing packets on the active interface."""
    print(f"[*] Starting packet capture on {INTERFACE}")
    print("[*] Monitoring for: SYN floods, port scans, ICMP floods, ARP spoofing")
    print("[*] Press Ctrl+C to stop\n")
    sniff(
        iface=INTERFACE,
        prn=process_packet,
        store=False  # don't store packets in memory, process and discard
    )

if __name__ == "__main__":
    from database import init_db
    init_db()
    start_sniffing()