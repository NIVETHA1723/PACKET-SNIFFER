from scapy.all import sniff, IP, TCP, UDP, ICMP

def packet_analyzer(packet):
    if IP in packet:
        src_ip = packet[IP].src
        dst_ip = packet[IP].dst
        protocol = packet[IP].proto

        if packet.haslayer(TCP):
            proto_name = "TCP"
        elif packet.haslayer(UDP):
            proto_name = "UDP"
        elif packet.haslayer(ICMP):
            proto_name = "ICMP"
        else:
            proto_name = "Other"

        print(f"\nSource IP      : {src_ip}")
        print(f"Destination IP : {dst_ip}")
        print(f"Protocol       : {proto_name}")

        # Display limited payload data (safe preview)
        if packet.haslayer(TCP) and packet[TCP].payload:
            payload = bytes(packet[TCP].payload)[:50]
            print(f"Payload (first 50 bytes): {payload}")
        elif packet.haslayer(UDP) and packet[UDP].payload:
            payload = bytes(packet[UDP].payload)[:50]
            print(f"Payload (first 50 bytes): {payload}")

print("=== Educational Packet Sniffer ===")
print("Run with admin privileges. Press Ctrl+C to stop.\n")

sniff(prn=packet_analyzer, store=False)
