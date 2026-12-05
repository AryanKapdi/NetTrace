
from scapy.all import rdpcap, IP, TCP, UDP, ICMP
from collections import Counter


def analyze_pcap(file_path):
    """
    Read a PCAP file and perform basic packet analysis.
    """

    packets = rdpcap(file_path)

    protocol_counts = Counter()
    port_counts = Counter()
    packet_details = []

    for packet_number, packet in enumerate(packets, start=1):

        # Basic packet information
        details = {
            "packet_number": packet_number,
            "packet_size": len(packet),
            "source_ip": "N/A",
            "destination_ip": "N/A",
            "protocol": "Other",
            "source_port": "N/A",
            "destination_port": "N/A"
        }

        # Extract IPv4 information
        if IP in packet:
            details["source_ip"] = packet[IP].src
            details["destination_ip"] = packet[IP].dst

        # Identify transport protocol and ports
        if TCP in packet:
            details["protocol"] = "TCP"
            details["source_port"] = packet[TCP].sport
            details["destination_port"] = packet[TCP].dport

        elif UDP in packet:
            details["protocol"] = "UDP"
            details["source_port"] = packet[UDP].sport
            details["destination_port"] = packet[UDP].dport

        elif ICMP in packet:
            details["protocol"] = "ICMP"

        elif IP in packet:
            details["protocol"] = "Other IP"

        # Update statistics
        protocol_counts[details["protocol"]] += 1

        if details["source_port"] != "N/A":
            port_counts[details["source_port"]] += 1
            port_counts[details["destination_port"]] += 1

        packet_details.append(details)

    return {
        "total_packets": len(packets),
        "protocol_counts": protocol_counts,
        "port_counts": port_counts,
        "packet_details": packet_details
    }


def display_analysis(results):

    print("\n========== NETTRACE PACKET ANALYSIS ==========")

    print(f"\nTotal Packets: {results['total_packets']}")

    print("\n--- Protocol Statistics ---")

    for protocol, count in results["protocol_counts"].most_common():
        percentage = (count / results["total_packets"]) * 100
        print(f"{protocol}: {count} packets ({percentage:.2f}%)")

    print("\n--- Port Statistics ---")

    for port, count in results["port_counts"].most_common():
        print(f"Port {port}: {count} occurrences")

    print("\n--- First 5 Packets ---")

    for packet in results["packet_details"][:5]:
        print(packet)
