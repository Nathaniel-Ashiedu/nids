from scapy.all import get_if_list, get_if_addr

print("192.168.43.174:")
for iface in get_if_list():
    ip = get_if_addr(iface)
    print(f"  {iface} → {ip}")