
from collections import Counter, defaultdict
from scapy.all import IP, TCP, UDP


# Ports that deserve attention during analysis
INTERESTING_PORTS = {
    21: "FTP",
    22: "SSH",
    23: "Telnet",
    445: "SMB",
    3306: "MySQL",
    3389: "RDP"
}


def detect_suspicious_traffic(packets):

    alerts = []

    source_packet_counts = Counter()
    source_destination_ports = defaultdict(set)

    for packet in packets:

        if IP not in packet:
            continue

        source_ip = packet[IP].src
        source_packet_counts[source_ip] += 1

        destination_port = None

        if TCP in packet:
            destination_port = packet[TCP].dport

        elif UDP in packet:
            destination_port = packet[UDP].dport

        if destination_port is None:
            continue

        # Check interesting destination ports
        if destination_port in INTERESTING_PORTS:

            alerts.append({
                "type": "Interesting Port",
                "source_ip": source_ip,
                "destination_ip": packet[IP].dst,
                "port": destination_port,
                "service": INTERESTING_PORTS[destination_port],
                "description": (
                    f"Traffic involving {INTERESTING_PORTS[destination_port]}"
                )
            })

        # Track unique destination ports per source IP
        source_destination_ports[source_ip].add(destination_port)

    # Possible port scanning detection
    for source_ip, ports in source_destination_ports.items():

        if len(ports) >= 10:

            alerts.append({
                "type": "Possible Port Scan",
                "source_ip": source_ip,
                "ports_contacted": len(ports),
                "description": (
                    f"Source contacted {len(ports)} different destination ports"
                )
            })

    # High packet volume detection
    for source_ip, count in source_packet_counts.items():

        if count >= 100:

            alerts.append({
                "type": "High Traffic Volume",
                "source_ip": source_ip,
                "packet_count": count,
                "description": (
                    f"Source generated {count} packets"
                )
            })

    return alerts


def display_alerts(alerts):

    print("\n========== NETTRACE SECURITY ANALYSIS ==========")

    if not alerts:
        print("\nNo suspicious activity detected.")
        print("This does not guarantee that the traffic is safe.")
        return

    for number, alert in enumerate(alerts, start=1):

        print(f"\nAlert {number}: {alert['type']}")

        for key, value in alert.items():

            if key != "type":
                print(f"{key.replace('_', ' ').title()}: {value}")

    print("\nAnalysis completed.")
