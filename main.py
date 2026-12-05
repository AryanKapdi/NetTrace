
import argparse
from scapy.all import rdpcap

from nettrace.analyzer import analyze_pcap, display_analysis
from nettrace.dns_analyzer import analyze_dns, display_dns_analysis
from nettrace.detector import detect_suspicious_traffic, display_alerts
from nettrace.capture import start_capture
from nettrace.report import generate_report


def analyze_command(args):

    print("\nReading PCAP file...")

    packets = rdpcap(args.file)

    # Basic packet analysis
    results = analyze_pcap(args.file)
    display_analysis(results)

    # DNS analysis
    dns_results = analyze_dns(packets)
    display_dns_analysis(dns_results)

    # Suspicious traffic detection
    alerts = detect_suspicious_traffic(packets)
    display_alerts(alerts)

    # Report generation
    if args.export:

        generate_report(results, args.export)


def live_command(args):

    start_capture(
        interface=args.interface,
        packet_count=args.count
    )


def main():

    parser = argparse.ArgumentParser(
        description="NetTrace - Network Packet Sniffer and Traffic Analyzer"
    )

    subparsers = parser.add_subparsers(
        dest="command",
        required=True
    )

    # Analyze command
    analyze_parser = subparsers.add_parser(
        "analyze",
        help="Analyze a PCAP file"
    )

    analyze_parser.add_argument(
        "file",
        help="Path to the PCAP file"
    )

    analyze_parser.add_argument(
        "--export",
        choices=["csv", "json"],
        help="Export analysis report"
    )

    analyze_parser.set_defaults(func=analyze_command)

    # Live capture command
    live_parser = subparsers.add_parser(
        "live",
        help="Capture live network traffic"
    )

    live_parser.add_argument(
        "-i",
        "--interface",
        required=True,
        help="Network interface to capture"
    )

    live_parser.add_argument(
        "-c",
        "--count",
        type=int,
        default=0,
        help="Number of packets to capture (0 means unlimited)"
    )

    live_parser.set_defaults(func=live_command)

    args = parser.parse_args()

    args.func(args)


if __name__ == "__main__":
    main()
