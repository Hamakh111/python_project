
import math
from collections import Counter

def calculate_entropy(domain):
    """Calcule l'entropie de Shannon d'un domaine."""
    if not domain:
        return 0.0

    frequencies = Counter(domain)
    length = len(domain)

    entropy = 0
    for count in frequencies.values():
        probability = count / length
        entropy -= probability * math.log2(probability)

    return round(entropy, 3)


def calculate_indicators(domain, qtype):
    """Calcule les indicateurs d'une requête DNS."""
    labels = domain.split(".")

    subdomain = labels[0] if len(labels) > 1 else domain

    return {
        "domain": domain,
        "entropy": calculate_entropy(domain),
        "domain_length": len(domain),
        "subdomain_length": len(subdomain),
        "is_txt": qtype == 16
    }


if __name__ == "__main__":
    test_domain = "a8f92kd73m.example.com"

    result = calculate_indicators(test_domain, 16)

    print("DNS Indicators")
    for key, value in result.items():
        print(f"{key}: {value}")
