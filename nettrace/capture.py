
from scapy.all import sniff, IP, TCP, UDP, ICMP


def analyze_live_packet(packet):

    print("\n--- Packet Captured ---")

    print(f"Packet Size: {len(packet)} bytes")

    if IP in packet:

        print(f"Source IP: {packet[IP].src}")
        print(f"Destination IP: {packet[IP].dst}")

    else:
        print("IP Information: Non-IPv4 packet")

    if TCP in packet:

        print("Protocol: TCP")
        print(f"Source Port: {packet[TCP].sport}")
        print(f"Destination Port: {packet[TCP].dport}")

    elif UDP in packet:

        print("Protocol: UDP")
        print(f"Source Port: {packet[UDP].sport}")
        print(f"Destination Port: {packet[UDP].dport}")

    elif ICMP in packet:

        print("Protocol: ICMP")

    else:
        print("Protocol: Other")


def start_capture(interface, packet_count=0):

    print("\n========== NETTRACE LIVE CAPTURE ==========")
    print(f"Interface: {interface}")

    if packet_count == 0:
        print("Capturing packets continuously. Press CTRL+C to stop.")
    else:
        print(f"Capturing {packet_count} packets.")

    try:

        sniff(
            iface=interface,
            prn=analyze_live_packet,
            count=packet_count,
            store=False
        )

    except KeyboardInterrupt:

        print("\nCapture stopped by user.")

    print("\nLive capture finished.")
