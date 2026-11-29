"""
Gestion de la base de données SQLite pour l'interface Web :
- Utilisateurs et contrôle d'accès
- Sessions d'authentification
- Historique des analyses PCAP effectuées
"""

import os
import sqlite3
from datetime import datetime
from typing import Optional, Dict, Any, List

DB_PATH = "dns_exfiltration.db"


def get_db_connection():
    """Crée une connexion SQLite avec retour par dictionnaire, sécurisée en multi-thread."""
    conn = sqlite3.connect(DB_PATH, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    """Initialise les tables de la base de données SQLite si elles n'existent pas."""
    conn = get_db_connection()
    cursor = conn.cursor()

    # Table des utilisateurs
    cursor.execute("""
    CREATE TABLE IF NOT EXISTS users (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        username TEXT UNIQUE NOT NULL,
        password_hash TEXT NOT NULL,
        salt TEXT NOT NULL,
        role TEXT NOT NULL DEFAULT 'analyst',
        created_at TEXT NOT NULL
    )
    """)

    # Table des sessions
    cursor.execute("""
    CREATE TABLE IF NOT EXISTS sessions (
        session_token TEXT PRIMARY KEY,
        username TEXT NOT NULL,
        created_at TEXT NOT NULL,
        expires_at TEXT NOT NULL,
        FOREIGN KEY (username) REFERENCES users(username) ON DELETE CASCADE
    )
    """)

    # Table des analyses de fichiers PCAP
    cursor.execute("""
    CREATE TABLE IF NOT EXISTS analyses (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        filename TEXT NOT NULL,
        created_at TEXT NOT NULL,
        total_queries INTEGER NOT NULL,
        normal_queries INTEGER NOT NULL,
        tunnel_queries INTEGER NOT NULL,
        dga_queries INTEGER NOT NULL,
        suspicious_queries INTEGER NOT NULL,
        global_risk_score INTEGER NOT NULL,
        severity TEXT NOT NULL,
        highest_risk_ip TEXT,
        report_json_path TEXT NOT NULL,
        report_csv_path TEXT NOT NULL
    )
    """)

    conn.commit()
    conn.close()


def insert_analysis(
    filename: str,
    summary: Dict[str, Any],
    risk_data: Dict[str, Any],
    report_json_path: str,
    report_csv_path: str
) -> int:
    """Enregistre le résultat d'une analyse dans l'historique de la base de données."""
    conn = get_db_connection()
    cursor = conn.cursor()

    overall = risk_data.get("overall", {})

    cursor.execute("""
    INSERT INTO analyses (
        filename, created_at, total_queries, normal_queries, tunnel_queries,
        dga_queries, suspicious_queries, global_risk_score, severity,
        highest_risk_ip, report_json_path, report_csv_path
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    """, (
        filename,
        datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        summary.get("total_queries", 0),
        summary.get("normal_queries", 0),
        summary.get("tunnel_queries", 0),
        summary.get("dga_queries", 0),
        summary.get("suspicious_queries", 0),
        overall.get("global_risk_score", 0),
        overall.get("severity", "Faible"),
        overall.get("highest_risk_ip", "N/A"),
        report_json_path,
        report_csv_path
    ))

    analysis_id = cursor.lastrowid
    conn.commit()
    conn.close()
    return analysis_id


def get_all_analyses() -> List[Dict[str, Any]]:
    """Récupère l'ensemble des analyses ordonnées de la plus récente à la plus ancienne."""
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute("SELECT * FROM analyses ORDER BY id DESC")
    rows = cursor.fetchall()
    conn.close()
    return [dict(row) for row in rows]


def get_analysis_by_id(analysis_id: int) -> Optional[Dict[str, Any]]:
    """Récupère les détails d'une analyse spécifique."""
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute("SELECT * FROM analyses WHERE id = ?", (analysis_id,))
    row = cursor.fetchone()
    conn.close()
    return dict(row) if row else None


if __name__ == "__main__":
    init_db()
    print("[+] Base de données SQLite initialisée avec succès.")
