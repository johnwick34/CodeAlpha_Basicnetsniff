from scapy.all import sniff, IP, TCP, UDP, Raw

def process_packet(packet):
    """
    This callback function processes each packet captured by the sniffer.
    """
    if IP in packet:
        ip_src = packet[IP].src
        ip_dst = packet[IP].dst
        protocol = packet[IP].proto
        
        proto_name = "Unknown"
        if protocol == 6:
            proto_name = "TCP"
        elif protocol == 17:
            proto_name = "UDP"
        elif protocol == 1:
            proto_name = "ICMP"

        print(f"\n[+] New Packet: {ip_src} -> {ip_dst} ({proto_name})")

        if TCP in packet:
            print(f"    Ports: {packet[TCP].sport} -> {packet[TCP].dport}")
        
        elif UDP in packet:
            print(f"    Ports: {packet[UDP].sport} -> {packet[UDP].dport}")

        if packet.haslayer(Raw):
            payload = packet[Raw].load.decode('utf-8', errors='ignore')
            print(f"    Payload: {payload[:100]}...") 

print("Starting Network Sniffer... Press Ctrl+C to stop.")
print("-" * 50)

sniff(prn=process_packet, store=False)
