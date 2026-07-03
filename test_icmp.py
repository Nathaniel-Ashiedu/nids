from scapy.all import send, IP, ICMP

print("Sending ICMP flood to localhost...")
for i in range(50):
    send(IP(src="10.0.0.1", dst="192.168.43.174")/ICMP(), verbose=False)
    
print("Done - check your dashboard!")