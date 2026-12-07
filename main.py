"""
Portail Web SOC - Détection d'Exfiltration de Données par DNS.
Lancement du serveur Web FastAPI avec Uvicorn.
"""
import uvicorn

if __name__ == "__main__":
    print("[*] Lancement du Portail Web SOC sur http://127.0.0.1:8000 ...")
    uvicorn.run("web.app:app", host="127.0.0.1", port=8000, reload=True)
