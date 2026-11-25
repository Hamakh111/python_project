"""
Module de détection heuristique d'exfiltration DNS et de DGA.
Utilise des seuils statistiques et lexicaux explicables pour qualifier le trafic.
"""

try:
    from src.indicators import calculate_indicators, extract_domain_parts
except ModuleNotFoundError:
    from indicators import calculate_indicators, extract_domain_parts


# ============================================================================
# SEUILS HEURISTIQUES EXPLICABLES (Paramètres configurables pour l'analyste)
# ============================================================================
THRESHOLDS = {
    "SUBDOMAIN_LENGTH_SUSPICIOUS": 30,     # Caractères
    "SUBDOMAIN_LENGTH_CRITICAL": 45,
    "DOMAIN_LENGTH_SUSPICIOUS": 50,
    "SUBDOMAIN_ENTROPY_SUSPICIOUS": 3.75,  # Échelle de Shannon
    "SUBDOMAIN_ENTROPY_CRITICAL": 4.10,
    "DIGITS_RATIO_SUSPICIOUS": 0.40,       # 40% de chiffres dans le sous-domaine
    "LONGEST_LABEL_CRITICAL": 50,          # Proche de la limite RFC de 63
    "HIGH_CONSONANT_RATIO": 0.75,          # Indicateur DGA (absence de voyelles)
    "TXT_RATIO_IP_SUSPICIOUS": 0.30,       # > 30% de requêtes TXT pour une IP
    "BURST_QPS_SUSPICIOUS": 5.0            # Plus de 5 requêtes par seconde
}


def analyze_vowels_consonants(text):
    """
    Calcule la proportion de consonnes et voyelles pour détecter des chaînes générées par DGA.
    """
    if not text:
        return 0.0, 0.0
    letters = [c.lower() for c in text if c.isalpha()]
    if not letters:
        return 0.0, 0.0
    vowels = sum(1 for c in letters if c in "aeiouy")
    consonants = len(letters) - vowels
    return round(vowels / len(letters), 3), round(consonants / len(letters), 3)


def detect_dns_record(record_or_domain, qtype=1, indicators=None):
    """
    Analyse une requête DNS unique et détermine si elle est suspecte ou normale.
    Fournit une liste d'explications détaillées et transparentes pour l'analyste SOC.
    
    Retourne :
        dict: {
            "is_suspicious": bool,
            "threat_type": "Normal" | "Tunnel" | "DGA" | "Suspicious",
            "confidence": float (0.0 à 1.0),
            "reasons": list[str]
        }
    """
    # Accepte soit un dictionnaire de requête, soit directement un domaine
    if isinstance(record_or_domain, dict):
        domain = record_or_domain.get("domain", "")
        qtype = record_or_domain.get("qtype", 1)
        indicators = record_or_domain
    else:
        domain = record_or_domain

    if indicators is None or "entropy" not in indicators:
        indicators = calculate_indicators(domain, qtype)

    # Détection et whitelist explicable du trafic local légitime (mDNS, ZeroConf, PTR .arpa)
    # Dans les réseaux d'entreprise ou domestiques, Chromecast et Bonjour diffusent des UUIDs sur .local
    lower_domain = domain.lower()
    if (
        lower_domain.endswith(".local")
        or lower_domain.endswith(".arpa")
        or "._tcp." in lower_domain
        or "._udp." in lower_domain
        or lower_domain.startswith("_")
    ):
        return {
            "is_suspicious": False,
            "threat_type": "Normal",
            "confidence": 0.99,
            "reasons": [
                "Trafic local de découverte de service ou résolution inverse (mDNS / Zeroconf / Bonjour / PTR) légitime."
            ]
        }

    subdomain = indicators.get("subdomain", "")
    subdomain_len = indicators.get("subdomain_length", 0)
    domain_len = indicators.get("domain_length", 0)
    subdomain_entropy = indicators.get("subdomain_entropy", 0.0)
    longest_label = indicators.get("longest_label", 0)
    digits_ratio = indicators.get("digits_ratio", 0.0)
    is_txt = indicators.get("is_txt", False)

    reasons = []
    tunnel_score = 0.0
    dga_score = 0.0

    # Règle 1 : Longueur extrême du sous-domaine (Tunneling / Data Exfiltration)
    if subdomain_len >= THRESHOLDS["SUBDOMAIN_LENGTH_CRITICAL"]:
        reasons.append(
            f"Longueur de sous-domaine critique ({subdomain_len} car. >= {THRESHOLDS['SUBDOMAIN_LENGTH_CRITICAL']}) : "
            "caractéristique d'un payload de données exfiltré par DNS."
        )
        tunnel_score += 0.45
    elif subdomain_len >= THRESHOLDS["SUBDOMAIN_LENGTH_SUSPICIOUS"]:
        reasons.append(
            f"Sous-domaine anormalement long ({subdomain_len} car. >= {THRESHOLDS['SUBDOMAIN_LENGTH_SUSPICIOUS']})."
        )
        tunnel_score += 0.25

    # Règle 2 : Entropie de Shannon élevée (Chiffrement / Compression)
    if subdomain_entropy >= THRESHOLDS["SUBDOMAIN_ENTROPY_CRITICAL"]:
        reasons.append(
            f"Entropie de Shannon critique ({subdomain_entropy} >= {THRESHOLDS['SUBDOMAIN_ENTROPY_CRITICAL']}) : "
            "distribution aléatoire ou chiffrée (AES / Base64 / Hex)."
        )
        tunnel_score += 0.35
        dga_score += 0.30
    elif subdomain_entropy >= THRESHOLDS["SUBDOMAIN_ENTROPY_SUSPICIOUS"] and subdomain_len >= 12:
        reasons.append(
            f"Entropie de Shannon élevée ({subdomain_entropy} >= {THRESHOLDS['SUBDOMAIN_ENTROPY_SUSPICIOUS']})."
        )
        tunnel_score += 0.20
        dga_score += 0.20

    # Règle 3 : Utilisation de requêtes TXT avec payload significatif
    if is_txt and (subdomain_len >= 15 or subdomain_entropy >= 3.6):
        reasons.append(
            "Requête DNS de type TXT combinée à un sous-domaine structuré/complexe : "
            "technique classique des outils C2 (ex: dnscat2, iodine)."
        )
        tunnel_score += 0.30

    # Règle 4 : Forte proportion de chiffres (Hex / hashes)
    if digits_ratio >= THRESHOLDS["DIGITS_RATIO_SUSPICIOUS"] and subdomain_len >= 12:
        reasons.append(
            f"Proportion élevée de chiffres ({int(digits_ratio * 100)}%) dans le sous-domaine : "
            "suspect d'encodage hexadécimal de données binaires."
        )
        tunnel_score += 0.20
        dga_score += 0.15

    # Règle 5 : Label proche de la limite maximale DNS (63 octets)
    if longest_label >= THRESHOLDS["LONGEST_LABEL_CRITICAL"]:
        reasons.append(
            f"Taille de label proche du maximum RFC ({longest_label} octets)."
        )
        tunnel_score += 0.15

    # Règle 6 : Analyse DGA (rapport consonnes / voyelles)
    target_for_dga = subdomain if subdomain else domain.split(".")[0]
    if len(target_for_dga) >= 10:
        _, cons_ratio = analyze_vowels_consonants(target_for_dga)
        if cons_ratio >= THRESHOLDS["HIGH_CONSONANT_RATIO"] and subdomain_entropy >= 3.4:
            reasons.append(
                f"Structure lexicale anormale (ratio consonnes {int(cons_ratio * 100)}%) : "
                "évocateur d'un nom de domaine généré par algorithme (DGA)."
            )
            dga_score += 0.35

    # Décision et qualification de la menace
    max_score = max(tunnel_score, dga_score)
    is_suspicious = max_score >= 0.40

    if not is_suspicious:
        threat_type = "Normal"
        confidence = round(1.0 - max_score, 2)
    elif tunnel_score >= dga_score:
        threat_type = "Tunnel"
        confidence = round(min(tunnel_score, 0.99), 2)
    else:
        threat_type = "DGA"
        confidence = round(min(dga_score, 0.99), 2)

    return {
        "is_suspicious": is_suspicious,
        "threat_type": threat_type,
        "confidence": confidence,
        "reasons": reasons if reasons else ["Trafic DNS conforme aux profils légitimes standards."]
    }


def analyze_dns_traffic(dns_records):
    """
    Parcourt une liste de requêtes DNS et applique la détection à chacune d'elles.
    Enrichit chaque enregistrement avec les indicateurs et le verdict de sécurité.
    """
    analyzed_records = []
    summary = {
        "total_queries": len(dns_records),
        "normal_queries": 0,
        "tunnel_queries": 0,
        "dga_queries": 0,
        "suspicious_queries": 0
    }

    for record in dns_records:
        domain = record.get("domain", "")
        qtype = record.get("qtype", 1)

        # Calcul des indicateurs
        ind = calculate_indicators(domain, qtype)
        record.update(ind)

        # Application de la détection
        verdict = detect_dns_record(record, qtype=qtype, indicators=ind)
        record.update(verdict)

        threat = verdict["threat_type"]
        if threat == "Normal":
            summary["normal_queries"] += 1
        else:
            summary["suspicious_queries"] += 1
            if threat == "Tunnel":
                summary["tunnel_queries"] += 1
            elif threat == "DGA":
                summary["dga_queries"] += 1

        analyzed_records.append(record)

    return analyzed_records, summary


if __name__ == "__main__":
    test_cases = [
        ("www.google.com", 1),
        ("self.events.data.microsoft.com", 1),
        ("7a8f92bd3e91402c89f4172a.tunnel.evilattacker.com", 16),
        ("xzkjpfq19m8vtwrz.biz", 1)
    ]

    print("=== TESTS DU MOTEUR DE DÉTECTION HEURISTIQUE ===")
    for domain, qtype in test_cases:
        res = detect_dns_record(domain, qtype)
        print(f"\nDomaine : {domain} (Type: {qtype})")
        print(f"  Classification : {res['threat_type']} (Confiance: {res['confidence'] * 100:.0f}%)")
        print(f"  Suspect : {res['is_suspicious']}")
        print("  Raisons :")
        for r in res["reasons"]:
            print(f"    - {r}")
