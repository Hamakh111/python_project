# DNS Exfiltration Detection — Portail Web SOC

Portail Web SOC d'analyse et de détection d'exfiltration de données par DNS (DNS Tunneling) et de domaines générés par algorithmes (DGA).

## Fonctionnalités de l'Interface

- **Authentification sécurisée** : Connexion par session avec hachage PBKDF2 et sel cryptographique.
- **Tableau de bord SOC** :
  - Métriques clés (total requêtes, requêtes saines, tunnels détectés, DGA, score de risque).
  - Graphiques dynamiques de répartition du trafic et des types DNS (Chart.js).
  - Journal des alertes récentes avec sévérité et explications contextuelles.
- **Module d'Importation PCAP** :
  - Téléversement direct de captures réseau `.pcap` et `.pcapng`.
- **Investigation Détaillée** :
  - Tableau interactif avec filtrage en direct par menace (Tous, Tunnel, DGA, Normal) et recherche textuelle.
  - Détail des indicateurs pour chaque requête (IP source, type, entropie de Shannon, longueur sous-domaine).
- **Historique & Exportation** :
  - Consultation de l'historique de toutes les analyses antérieures.
  - Exportation des rapports au format CSV et JSON.

## Architecture

```
DNS_Exfiltration_Detection/
│
├── web/
│   ├── app.py                  # Application FastAPI et routes
│   ├── auth.py                 # Authentification PBKDF2 et sessions
│   ├── database.py             # Gestionnaire de base de données SQLite
│   ├── static/
│   │   └── css/style.css       # Thème sombre SOC
│   └── templates/
│       ├── base.html           # Structure commune et navigation
│       ├── login.html          # Page de connexion
│       ├── dashboard.html      # Tableau de bord principal
│       ├── analysis.html       # Vue d'investigation détaillée
│       └── history.html        # Historique des analyses
│
├── main.py                     # Script de lancement du serveur Web
├── requirements.txt            # Dépendances Python nécessaires
└── README.md                   # Documentation du projet
```

## Installation & Démarrage

1. **Installer les dépendances** :
```bash
pip install -r requirements.txt
```

2. **Lancer l'application** :
```bash
python main.py
```

3. **Accéder à l'interface** :
Ouvrir un navigateur web et se rendre sur :
👉 **http://127.0.0.1:8000**
