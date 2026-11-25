"""
Générateur de dataset labellisé pour l'apprentissage automatique (ML).
Génère un dataset représentatif de noms de domaine :
- Normal : domaines légitimes et services web standards
- Tunnel : exfiltration DNS (payloads hex, base32/base64, outils style iodine/dnscat2)
- DGA : domaines générés par des familles de malwares (Conficker, Cryptolocker, etc.)
"""

import os
import random
import string
import pandas as pd

# Données de référence légitimes
LEGITIMATE_ROOTS = [
    "google.com", "microsoft.com", "apple.com", "amazon.com", "cloudflare.com",
    "github.com", "wikipedia.org", "netflix.com", "yahoo.com", "reddit.com",
    "linkedin.com", "twitter.com", "instagram.com", "openai.com", "bing.com",
    "spotify.com", "gitlab.com", "adobe.com", "salesforce.com", "dropbox.com",
    "zoom.us", "slack.com", "office.com", "live.com", "azure.com", "aws.amazon.com",
    "ovh.com", "orange.fr", "free.fr", "lefigaro.fr", "lemonde.fr", "service-public.fr",
    "sncf.connect", "banque-populaire.fr", "credit-agricole.fr", "impots.gouv.fr",
    "univ-paris1.fr", "sorbonne-universite.fr", "insa-lyon.fr", "polytechnique.edu"
]

LEGITIMATE_SUBDOMAINS = [
    "www", "api", "mail", "cdn", "static", "login", "auth", "portal", "dev", "app",
    "cloud", "connect", "secure", "smtp", "vpn", "gateway", "service", "support",
    "billing", "assets", "img", "doc", "blog", "status", "store", "account", "web"
]

C2_BASE_DOMAINS = [
    "tunneldns.net", "dnsc2server.com", "exfil-route.org", "ns1-command.io",
    "tunnel-broker.biz", "data-relay.xyz", "ns-query.info", "hidden-stream.top",
    "sync-host.club", "darknet-relay.pro", "c2-exfil.online", "dns-pipe.net"
]

DGA_TLDS = [".com", ".net", ".org", ".info", ".biz", ".ru", ".cc", ".su", ".top", ".xyz"]


def generate_normal_domains(count=1000):
    """Génère des noms de domaine légitimes avec et sans sous-domaines réalistes."""
    domains = []
    for _ in range(count):
        root = random.choice(LEGITIMATE_ROOTS)
        choice = random.random()
        if choice < 0.25:
            # Domaine racine seul
            domains.append(root)
        elif choice < 0.75:
            # 1 sous-domaine réaliste
            sub = random.choice(LEGITIMATE_SUBDOMAINS)
            domains.append(f"{sub}.{root}")
        else:
            # 2 sous-domaines réalistes (ex: api.v2.service.google.com)
            sub1 = random.choice(LEGITIMATE_SUBDOMAINS)
            sub2 = random.choice(["v1", "v2", "prod", "staging", "eu", "us", "asia", "emea"])
            domains.append(f"{sub2}.{sub1}.{root}")
    return domains


def generate_tunneling_domains(count=800):
    """Génère des domaines simulant l'exfiltration DNS (payloads hexadécimaux et base32/64)."""
    domains = []
    hex_chars = "0123456789abcdef"
    base32_chars = "abcdefghijklmnopqrstuvwxyz234567"
    
    for _ in range(count):
        c2 = random.choice(C2_BASE_DOMAINS)
        encoding_style = random.choice(["hex", "base32", "chunked_hex", "iodine_style"])
        
        if encoding_style == "hex":
            # Payload hexadécimal continu (ex: 28 à 56 caractères)
            length = random.randint(28, 56)
            payload = "".join(random.choices(hex_chars, k=length))
            domains.append(f"{payload}.{c2}")
            
        elif encoding_style == "base32":
            # Payload Base32 continu
            length = random.randint(25, 50)
            payload = "".join(random.choices(base32_chars, k=length))
            domains.append(f"{payload}.{c2}")
            
        elif encoding_style == "chunked_hex":
            # Multiples labels hexadécimaux (ex: part1.part2.part3.tunnel.com)
            part1 = "".join(random.choices(hex_chars, k=random.randint(16, 28)))
            part2 = "".join(random.choices(hex_chars, k=random.randint(16, 28)))
            domains.append(f"{part1}.{part2}.{c2}")
            
        elif encoding_style == "iodine_style":
            # Style outil Iodine / dnscat2 (id de session + données)
            session_id = "".join(random.choices(hex_chars, k=8))
            seq_num = random.randint(1, 9999)
            data = "".join(random.choices(hex_chars, k=random.randint(20, 40)))
            domains.append(f"{session_id}.seq{seq_num}.{data}.{c2}")
            
    return domains


def generate_dga_domains(count=800):
    """Génère des domaines DGA simulant diverses familles de malwares (Conficker, Cryptolocker, etc.)."""
    domains = []
    consonants = "bcdfghjklmnpqrstvwxz"
    alphanumeric = string.ascii_lowercase + "0123456789"
    
    for _ in range(count):
        tld = random.choice(DGA_TLDS)
        family_style = random.choice(["random_consonants", "alphanumeric_hash", "pseudo_words"])
        
        if family_style == "random_consonants":
            # Suite quasi-exclusive de consonnes (très haute entropie / pas de voyelles)
            length = random.randint(12, 22)
            name = "".join(random.choices(consonants, k=length))
            domains.append(f"{name}{tld}")
            
        elif family_style == "alphanumeric_hash":
            # Mélange lettres et chiffres aléatoires
            length = random.randint(14, 25)
            name = "".join(random.choices(alphanumeric, k=length))
            domains.append(f"{name}{tld}")
            
        elif family_style == "pseudo_words":
            # Concaténation aléatoire de syllabes bizarres
            syllables = ["zox", "kru", "vyn", "pliq", "froz", "gwy", "trak", "bex", "jyn", "qur"]
            chosen = random.sample(syllables, k=random.randint(3, 5))
            num = str(random.randint(10, 999))
            name = "".join(chosen) + num
            domains.append(f"{name}{tld}")
            
    return domains


def build_dataset(output_path="data/datasets/dns_dataset.csv"):
    """Construit et enregistre le dataset complet."""
    os.makedirs(os.path.dirname(output_path), exist_ok=True)
    
    random.seed(42)
    normal = generate_normal_domains(1200)
    tunnel = generate_tunneling_domains(900)
    dga = generate_dga_domains(900)
    
    data = []
    for d in normal:
        data.append({"domain": d, "label": "Normal"})
    for d in tunnel:
        data.append({"domain": d, "label": "Tunnel"})
    for d in dga:
        data.append({"domain": d, "label": "DGA"})
        
    df = pd.DataFrame(data)
    # Mélange aléatoire
    df = df.sample(frac=1, random_state=42).reset_index(drop=True)
    df.to_csv(output_path, index=False)
    
    print(f"[+] Dataset généré avec succès dans : {output_path}")
    print(f"    Total exemples : {len(df)}")
    print(df["label"].value_counts().to_string())
    return df


if __name__ == "__main__":
    build_dataset()
