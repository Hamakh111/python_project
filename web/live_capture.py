"""
Capture DNS en temps réel avec Scapy (AsyncSniffer).
"""
import math
import threading
from collections import Counter, deque
from datetime import datetime
from typing import Any, Dict, List, Optional

from scapy.all import AsyncSniffer, DNS, DNSQR, IP  # type: ignore

QTYPE_MAP = {
    1: "A",
    2: "NS",
    5: "CNAME",
    6: "SOA",
    12: "PTR",
    15: "MX",
    16: "TXT",
    28: "AAAA",
    33: "SRV",
    255: "ANY",
}


def _shannon_entropy(text: str) -> float:
    if not text:
        return 0.0
    counts = Counter(text)
    length = len(text)
    return round(-sum((c / length) * math.log2(c / length) for c in counts.values()), 2)


def _classify_dns(domain: str, qtype_name: str) -> tuple[float, int, str, List[str]]:
    parts = domain.rstrip(".").split(".")
    subdomain = parts[0] if len(parts) > 2 else ""
    sub_len = len(subdomain)
    entropy = _shannon_entropy(subdomain or domain)
    reasons: List[str] = []

    if sub_len > 30:
        reasons.append("Sous-domaine long")
    if entropy >= 3.8:
        reasons.append("Entropie élevée")
    if qtype_name in ("TXT", "NULL", "CNAME") and sub_len > 15:
        reasons.append(f"Type {qtype_name} suspect")

    if len(reasons) >= 2:
        threat_type = "Tunnel"
    elif len(reasons) == 1:
        threat_type = "DGA"
    else:
        threat_type = "Normal"

    return entropy, sub_len, threat_type, reasons


class LiveDNSCapture:
    def __init__(self, max_records: int = 200):
        self._lock = threading.Lock()
        self._sniffer: Optional[AsyncSniffer] = None
        self._records: deque[Dict[str, Any]] = deque(maxlen=max_records)
        self._counter = 0
        self.running = False
        self.last_error: Optional[str] = None

    def _handle_packet(self, pkt) -> None:
        if not (pkt.haslayer(DNS) and pkt.haslayer(DNSQR) and pkt.haslayer(IP)):
            return
        dns_layer = pkt[DNS]
        if dns_layer.qr != 0:  # uniquement les requêtes DNS
            return

        qname = dns_layer[DNSQR].qname
        domain = qname.decode("utf-8", errors="replace").rstrip(".") if isinstance(qname, bytes) else str(qname).rstrip(".")
        qtype_code = dns_layer[DNSQR].qtype
        qtype_name = QTYPE_MAP.get(qtype_code, str(qtype_code))
        src_ip = pkt[IP].src

        entropy, sub_len, threat_type, reasons = _classify_dns(domain, qtype_name)

        with self._lock:
            self._counter += 1
            self._records.appendleft({
                "request_id": self._counter,
                "timestamp": datetime.now().strftime("%H:%M:%S"),
                "source_ip": src_ip,
                "domain": domain,
                "record_type": qtype_name,
                "entropy": entropy,
                "subdomain_length": sub_len,
                "threat_type": threat_type,
                "reasons": reasons,
            })

    def start(self, iface: Optional[str] = None) -> Dict[str, Any]:
        with self._lock:
            if self.running:
                return {"status": "already_running"}
            self.last_error = None
            try:
                kwargs: Dict[str, Any] = {
                    "filter": "udp port 53",
                    "prn": self._handle_packet,
                    "store": False,
                }
                if iface:
                    kwargs["iface"] = iface
                self._sniffer = AsyncSniffer(**kwargs)
                self._sniffer.start()
                self.running = True
                return {"status": "started"}
            except Exception as exc:
                self.last_error = str(exc)
                self.running = False
                self._sniffer = None
                return {"status": "error", "detail": self.last_error}

    def stop(self) -> Dict[str, Any]:
        with self._lock:
            if not self.running or self._sniffer is None:
                self.running = False
                return {"status": "stopped"}
            try:
                self._sniffer.stop()
            except Exception as exc:
                self.last_error = str(exc)
            finally:
                self._sniffer = None
                self.running = False
            return {"status": "stopped"}

    def status(self) -> Dict[str, Any]:
        with self._lock:
            return {
                "running": self.running,
                "count": len(self._records),
                "total_captured": self._counter,
                "last_error": self.last_error,
            }

    def get_records(self) -> List[Dict[str, Any]]:
        with self._lock:
            return list(self._records)


live_capture = LiveDNSCapture()
