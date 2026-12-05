
import unittest
from scapy.all import rdpcap

from nettrace.analyzer import analyze_pcap
from nettrace.dns_analyzer import analyze_dns
from nettrace.detector import detect_suspicious_traffic


class TestNetTrace(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.pcap_file = "samples/dns.pcap"
        cls.packets = rdpcap(cls.pcap_file)

    def test_packet_analysis(self):
        results = analyze_pcap(self.pcap_file)

        self.assertEqual(results["total_packets"], 38)
        self.assertEqual(results["protocol_counts"]["UDP"], 38)

    def test_dns_analysis(self):
        results = analyze_dns(self.packets)

        self.assertEqual(results["total_queries"], 19)
        self.assertEqual(results["total_responses"], 19)

    def test_suspicious_detection(self):
        alerts = detect_suspicious_traffic(self.packets)

        self.assertEqual(alerts, [])


if __name__ == "__main__":
    unittest.main()
