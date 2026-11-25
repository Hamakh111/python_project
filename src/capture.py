
from scapy.all import rdpcap, DNS, DNSQR, IP, IPv6
from datetime import datetime


def analyze_pcap(file_path):

    print("\n========== DNS TRAFFIC ANALYSIS ==========\n")

    try:
        packets = rdpcap(file_path)

    except FileNotFoundError:
        print("Erreur : fichier PCAP introuvable.")
        return

    except Exception as error:
        print(f"Erreur de lecture : {error}")
        return

    dns_count = 0

    for packet in packets:

        if DNS in packet and packet[DNS].qr == 0:

            dns_count += 1

            dns = packet[DNS]

            # Adresse IP source
            if IP in packet:
                source_ip = packet[IP].src
            elif IPv6 in packet:
                source_ip = packet[IPv6].src
            else:
                source_ip = "Unknown"

            # Nom de domaine
            if DNSQR in packet:
                domain = packet[DNSQR].qname.decode(
                    "utf-8", errors="replace"
                ).rstrip(".")
                qtype = packet[DNSQR].qtype
            else:
                continue

            # Type DNS
            dns_types = {
                1: "A",
                2: "NS",
                5: "CNAME",
                15: "MX",
                16: "TXT",
                28: "AAAA"
            }

            record_type = dns_types.get(qtype, str(qtype))

            # Date et heure
            timestamp = datetime.fromtimestamp(
                float(packet.time)
            )

            print(f"DNS Request #{dns_count}")
            print(f"Date       : {timestamp}")
            print(f"Source IP  : {source_ip}")
            print(f"Domain     : {domain}")
            print(f"DNS Type   : {record_type}")
            print("----------------------------------------")

    print("\n========== ANALYSIS SUMMARY ==========")
    print(f"Total DNS requests: {dns_count}")


if __name__ == "__main__":

    analyze_pcap("data/pcap/normal_dns.pcapng")
