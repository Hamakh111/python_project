
import math
from collections import Counter
from datetime import datetime


def calculate_entropy(text):
    """
    Calcule l'entropie de Shannon d'une chaîne de caractères (domaine ou sous-domaine).
    Formule : H = - sum(p_i * log2(p_i))
    Une entropie élevée (> 3.8 - 4.0) indique du contenu chiffré, encodé ou aléatoire (DGA / Tunneling).
    """
    if not text:
        return 0.0

    frequencies = Counter(text)
    length = len(text)

    entropy = 0.0
    for count in frequencies.values():
        probability = count / length
        entropy -= probability * math.log2(probability)

    return round(entropy, 3)


def extract_domain_parts(domain):
    """
    Extrait le sous-domaine et le domaine principal d'un FQDN.
    Exemples :
    - 'a8f92kd73m.example.com' -> ('a8f92kd73m', 'example.com')
    - 'sub.data.evil.org'      -> ('sub.data', 'evil.org')
    - 'google.com'             -> ('', 'google.com')
    """
    if not domain:
        return "", ""

    labels = domain.strip(".").split(".")
    if len(labels) <= 2:
        # Domaine racine ou tld seul
        return "", ".".join(labels)

    subdomain = ".".join(labels[:-2])
    root_domain = ".".join(labels[-2:])
    return subdomain, root_domain


def calculate_indicators(domain, qtype):
    """
    Calcule un ensemble d'indicateurs statistiques et lexicaux pour une requête DNS.
    Compatible avec la version initiale tout en fournissant des indicateurs avancés.
    """
    if not domain:
        domain = ""

    subdomain, root_domain = extract_domain_parts(domain)
    # Si pas de sous-domaine distinct, on analyse le premier label
    labels = domain.split(".")
    first_label = labels[0] if labels else ""
    target_payload = subdomain if subdomain else first_label

    domain_len = len(domain)
    subdomain_len = len(target_payload)
    longest_label = max((len(l) for l in labels), default=0)

    # Ratio de chiffres (utile pour détecter l'encodage hexadécimal et DGA)
    digits_count = sum(c.isdigit() for c in target_payload)
    digits_ratio = round(digits_count / subdomain_len, 3) if subdomain_len > 0 else 0.0

    # Ratio de majuscules (utile pour base64)
    upper_count = sum(c.isupper() for c in target_payload)
    upper_ratio = round(upper_count / subdomain_len, 3) if subdomain_len > 0 else 0.0

    subdomain_entropy = calculate_entropy(target_payload)
    full_entropy = calculate_entropy(domain)

    return {
        "domain": domain,
        "subdomain": subdomain,
        "root_domain": root_domain,
        "entropy": full_entropy,
        "subdomain_entropy": subdomain_entropy,
        "domain_length": domain_len,
        "subdomain_length": subdomain_len,
        "longest_label": longest_label,
        "num_labels": len(labels),
        "digits_ratio": digits_ratio,
        "upper_ratio": upper_ratio,
        "is_txt": qtype == 16,
        "qtype": qtype
    }


def calculate_ip_statistics(dns_records):
    """
    Agrège les requêtes DNS par adresse IP source pour calculer des métriques comportementales :
    - Nombre total de requêtes
    - Proportion de requêtes TXT
    - Fréquence des requêtes (requêtes par seconde)
    - Nombre de domaines distincts contactés
    - Entropie moyenne des requêtes
    """
    if not dns_records:
        return {}

    ip_groups = {}
    for req in dns_records:
        ip = req.get("source_ip", "Unknown")
        if ip not in ip_groups:
            ip_groups[ip] = []
        ip_groups[ip].append(req)

    ip_stats = {}
    for ip, records in ip_groups.items():
        total = len(records)
        txt_count = sum(1 for r in records if r.get("qtype") == 16 or r.get("record_type") == "TXT")
        txt_ratio = round(txt_count / total, 3) if total > 0 else 0.0

        domains = set(r.get("domain", "") for r in records if r.get("domain"))
        entropies = [calculate_entropy(r.get("domain", "")) for r in records]
        avg_entropy = round(sum(entropies) / len(entropies), 3) if entropies else 0.0

        lengths = [len(r.get("domain", "")) for r in records]
        avg_length = round(sum(lengths) / len(lengths), 1) if lengths else 0.0

        # Calcul de la durée et de la fréquence
        timestamps = [r["timestamp"] for r in records if isinstance(r.get("timestamp"), datetime)]
        if len(timestamps) >= 2:
            duration_sec = (max(timestamps) - min(timestamps)).total_seconds()
            qps = round(total / duration_sec, 2) if duration_sec > 0 else float(total)
        else:
            duration_sec = 0.0
            qps = float(total)

        ip_stats[ip] = {
            "total_requests": total,
            "txt_count": txt_count,
            "txt_ratio": txt_ratio,
            "distinct_domains_count": len(domains),
            "avg_entropy": avg_entropy,
            "avg_domain_length": avg_length,
            "duration_seconds": round(duration_sec, 2),
            "queries_per_second": qps
        }

    return ip_stats


if __name__ == "__main__":
    test_domain = "a8f92kd73m.example.com"
    result = calculate_indicators(test_domain, 16)

    print("=== DNS Indicators (Single Request) ===")
    for key, value in result.items():
        print(f"  {key}: {value}")
