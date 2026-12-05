
import csv
import json
import os


def generate_report(results, output_format="json"):

    os.makedirs("reports", exist_ok=True)

    packet_details = results["packet_details"]

    if output_format == "csv":

        file_path = "reports/packet_report.csv"

        fieldnames = [
            "packet_number",
            "packet_size",
            "source_ip",
            "destination_ip",
            "protocol",
            "source_port",
            "destination_port"
        ]

        with open(file_path, "w", newline="") as file:

            writer = csv.DictWriter(
                file,
                fieldnames=fieldnames
            )

            writer.writeheader()
            writer.writerows(packet_details)

    elif output_format == "json":

        file_path = "reports/packet_report.json"

        report_data = {
            "total_packets": results["total_packets"],
            "protocol_counts": dict(results["protocol_counts"]),
            "port_counts": dict(results["port_counts"]),
            "packet_details": packet_details
        }

        with open(file_path, "w") as file:

            json.dump(
                report_data,
                file,
                indent=4
            )

    else:
        raise ValueError("Unsupported format. Use csv or json.")

    print(f"\nReport successfully generated: {file_path}")

    return file_path
