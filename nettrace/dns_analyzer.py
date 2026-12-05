
from scapy.all import DNS, DNSQR, DNSRR


def analyze_dns(packets):

    dns_queries = []
    dns_responses = []

    for packet in packets:

        if DNS not in packet:
            continue

        dns = packet[DNS]

        # DNS query
        if dns.qr == 0:

            if DNSQR in packet:
                domain = packet[DNSQR].qname.decode(
                    "utf-8", errors="replace"
                ).rstrip(".")

                dns_queries.append(domain)

        # DNS response
        elif dns.qr == 1:

            response_data = []

            answer = dns.an

            # Extract all DNS answers
            for _ in range(dns.ancount):

                if not isinstance(answer, DNSRR):
                    break

                response_data.append(answer.rdata)
                answer = answer.payload

            dns_responses.append(response_data)

    return {
        "total_queries": len(dns_queries),
        "total_responses": len(dns_responses),
        "queries": dns_queries,
        "responses": dns_responses
    }


def display_dns_analysis(results):

    print("\n========== NETTRACE DNS ANALYSIS ==========")

    print("\n--- DNS Queries ---")

    for domain in results["queries"]:
        print(f"Query Domain: {domain}")

    print("\n--- DNS Responses ---")

    for index, response in enumerate(results["responses"], start=1):
        print(f"Response {index}: {response}")

    print("\n--- DNS Summary ---")

    print(f"Total Queries: {results['total_queries']}")
    print(f"Total Responses: {results['total_responses']}")
