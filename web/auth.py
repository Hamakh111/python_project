"""
Module de gestion de l'authentification et de la sécurité des sessions :
- Hachage cryptographique robuste des mots de passe (PBKDF2-HMAC-SHA256 avec sel aléatoire)
- Protection contre les injections et mots de passe en clair
- Gestion des jetons de session sécurisés avec expiration
"""

import hashlib
import secrets
from datetime import datetime, timedelta
from typing import Optional, Dict, Any
from web.database import get_db_connection, init_db

SESSION_EXPIRATION_HOURS = 12
HASH_ITERATIONS = 100_000


def hash_password(password: str, salt: Optional[str] = None) -> tuple[str, str]:
    """
    Hache un mot de passe en utilisant PBKDF2-HMAC-SHA256 avec 100 000 itérations.
    Génère un sel aléatoire cryptographique de 32 octets (64 hex).
    """
    if salt is None:
        salt = secrets.token_hex(32)

    pwd_hash = hashlib.pbkdf2_hmac(
        "sha256",
        password.encode("utf-8"),
        salt.encode("utf-8"),
        HASH_ITERATIONS
    ).hex()

    return pwd_hash, salt


def verify_password(password: str, stored_hash: str, salt: str) -> bool:
    """Vérifie si le mot de passe fourni correspond au condensat stocké (temps constant)."""
    check_hash, _ = hash_password(password, salt=salt)
    return secrets.compare_digest(stored_hash, check_hash)


def create_user(username: str, password: str, role: str = "analyst") -> bool:
    """Crée un nouvel utilisateur avec mot de passe haché et salé."""
    init_db()
    conn = get_db_connection()
    cursor = conn.cursor()

    pwd_hash, salt = hash_password(password)
    now = datetime.now().isoformat()

    try:
        cursor.execute("""
        INSERT INTO users (username, password_hash, salt, role, created_at)
        VALUES (?, ?, ?, ?, ?)
        """, (username.strip().lower(), pwd_hash, salt, role, now))
        conn.commit()
        return True
    except Exception as e:
        print(f"[!] Erreur de création utilisateur : {e}")
        return False
    finally:
        conn.close()


def authenticate_user(username: str, password: str) -> Optional[Dict[str, Any]]:
    """Vérifie les identifiants d'un utilisateur et retourne son profil en cas de succès."""
    init_db()
    conn = get_db_connection()
    cursor = conn.cursor()

    cursor.execute("SELECT * FROM users WHERE username = ?", (username.strip().lower(),))
    user = cursor.fetchone()
    conn.close()

    if not user:
        return None

    if verify_password(password, user["password_hash"], user["salt"]):
        return {
            "id": user["id"],
            "username": user["username"],
            "role": user["role"]
        }
    return None


def create_session(username: str) -> str:
    """Crée un jeton de session cryptographique aléatoire avec expiration."""
    conn = get_db_connection()
    cursor = conn.cursor()

    token = secrets.token_urlsafe(32)
    created_at = datetime.now()
    expires_at = created_at + timedelta(hours=SESSION_EXPIRATION_HOURS)

    cursor.execute("""
    INSERT INTO sessions (session_token, username, created_at, expires_at)
    VALUES (?, ?, ?, ?)
    """, (token, username, created_at.isoformat(), expires_at.isoformat()))

    conn.commit()
    conn.close()
    return token


def validate_session(token: Optional[str]) -> Optional[str]:
    """Vérifie si le jeton de session est valide et non expiré. Retourne le nom d'utilisateur."""
    if not token:
        return None

    conn = get_db_connection()
    cursor = conn.cursor()

    cursor.execute("SELECT * FROM sessions WHERE session_token = ?", (token,))
    session = cursor.fetchone()
    conn.close()

    if not session:
        return None

    expires_at = datetime.fromisoformat(session["expires_at"])
    if datetime.now() > expires_at:
        # Session expirée : suppression
        delete_session(token)
        return None

    return session["username"]


def delete_session(token: str):
    """Supprime une session active (Déconnexion)."""
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute("DELETE FROM sessions WHERE session_token = ?", (token,))
    conn.commit()
    conn.close()


def ensure_default_admin():
    """Garantit l'existence d'un compte administrateur initial si la base est neuve."""
    init_db()
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute("SELECT COUNT(*) as count FROM users")
    count = cursor.fetchone()["count"]
    conn.close()

    if count == 0:
        create_user("admin", "Admin123!", role="admin")
        print("[+] Compte administrateur initial créé : Identifiant 'admin' / Mot de passe 'Admin123!'")


if __name__ == "__main__":
    ensure_default_admin()
