
import os
import sys
import logging
import ctypes
from datetime import datetime

# Empêcher le pop-up NpcapHelper.exe sous Windows lors de l'analyse PCAP hors-ligne
if sys.platform == "win32":
    logging.getLogger("scapy.loading").setLevel(logging.CRITICAL)
    try:
        _orig_load = ctypes.cdll.LoadLibrary
        def _safe_load(path):
            if isinstance(path, str) and ("Packet.dll" in path or "wpcap.dll" in path):
                raise OSError("Npcap disabled for offline PCAP analysis")
            return _orig_load(path)
        ctypes.cdll.LoadLibrary = _safe_load
    except Exception:
        pass

from scapy.all import rdpcap, DNS, DNSQR, IP, IPv6


def analyze_pcap(file_path, verbose=True):
    """
    Lit un fichier PCAP ou PCAPNG, extrait les requêtes DNS,
    affiche le résumé si verbose=True et retourne la liste structurée des requêtes.
    """
    if verbose:
        print("\n========== DNS TRAFFIC ANALYSIS ==========\n")

    try:
        packets = rdpcap(file_path)

    except FileNotFoundError:
        print("Erreur : fichier PCAP introuvable.")
        return []

    except Exception as error:
        print(f"Erreur de lecture : {error}")
        return []

    dns_requests = []
    dns_count = 0

    dns_types = {
        1: "A",
        2: "NS",
        5: "CNAME",
        6: "SOA",
        12: "PTR",
        15: "MX",
        16: "TXT",
        28: "AAAA",
        33: "SRV"
    }

    for packet in packets:
        # Vérifie si c'est un paquet DNS et si qr == 0 (Requête DNS)
        if DNS in packet and packet[DNS].qr == 0:
            dns_count += 1

            # Adresse IP source
            if IP in packet:
                source_ip = packet[IP].src
            elif IPv6 in packet:
                source_ip = packet[IPv6].src
            else:
                source_ip = "Unknown"

            # Nom de domaine et type de requête
            if DNSQR in packet and packet[DNSQR].qname:
                domain = packet[DNSQR].qname.decode(
                    "utf-8", errors="replace"
                ).rstrip(".")
                qtype = packet[DNSQR].qtype
            else:
                continue

            record_type = dns_types.get(qtype, str(qtype))

            # Date et heure
            timestamp = datetime.fromtimestamp(float(packet.time))

            record = {
                "request_id": dns_count,
                "timestamp": timestamp,
                "source_ip": source_ip,
                "domain": domain,
                "qtype": qtype,
                "record_type": record_type
            }
            dns_requests.append(record)

            if verbose:
                print(f"DNS Request #{dns_count}")
                print(f"Date       : {timestamp}")
                print(f"Source IP  : {source_ip}")
                print(f"Domain     : {domain}")
                print(f"DNS Type   : {record_type}")
                print("----------------------------------------")

    if verbose:
        print("\n========== ANALYSIS SUMMARY ==========")
        print(f"Total DNS requests: {dns_count}")

    return dns_requests


if __name__ == "__main__":

    analyze_pcap("data/pcap/normal_dns.pcapng")
