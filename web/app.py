"""
Application Web FastAPI pour le système DNS Exfiltration Detection.
Gère :
- L'authentification sécurisée des analystes (sessions avec hachage PBKDF2)
- Le tableau de bord SOC avec indicateurs temps réel et graphiques
- Le téléversement et l'analyse de fichiers PCAP / PCAPNG
- La visualisation interactive des requêtes et les explications SOC
- L'historique et l'exportation des rapports (CSV / JSON)
"""

import os
import shutil
from datetime import datetime
from typing import Optional

from fastapi import FastAPI, Request, Form, UploadFile, File, Depends, HTTPException, status
from fastapi.responses import HTMLResponse, RedirectResponse, FileResponse, JSONResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates

from web.database import (
    init_db,
    insert_analysis,
    get_all_analyses,
    get_analysis_by_id
)
from web.auth import (
    ensure_default_admin,
    authenticate_user,
    create_session,
    validate_session,
    delete_session
)
import csv
import json
from contextlib import asynccontextmanager

# Configuration des dossiers nécessaires
os.makedirs("web/static/css", exist_ok=True)
os.makedirs("web/static/js", exist_ok=True)
os.makedirs("web/templates", exist_ok=True)
os.makedirs("reports", exist_ok=True)
os.makedirs("data/pcap", exist_ok=True)


def load_json_report(report_path: str):
    """Charge un rapport JSON."""
    with open(report_path, "r", encoding="utf-8") as f:
        return json.load(f)


def generate_csv_report(records, output_path: str):
    """Génère un rapport CSV de secours."""
    os.makedirs(os.path.dirname(output_path), exist_ok=True)
    with open(output_path, "w", newline="", encoding="utf-8") as f:
        fieldnames = ["request_id", "timestamp", "source_ip", "domain", "record_type", "entropy", "threat_type"]
        writer = csv.DictWriter(f, fieldnames=fieldnames, extrasaction="ignore")
        writer.writeheader()
        for r in records:
            writer.writerow(r)


def generate_json_report(records, summary, risk_data, output_path: str, pcap_filename=""):
    """Génère un rapport JSON de secours."""
    os.makedirs(os.path.dirname(output_path), exist_ok=True)
    report = {
        "pcap_filename": pcap_filename,
        "analyzed_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "summary": summary,
        "risk_evaluation": risk_data,
        "top_suspicious_queries": [r for r in records if r.get("threat_type") != "Normal"][:20],
        "detailed_queries": records
    }
    with open(output_path, "w", encoding="utf-8") as f:
        json.dump(report, f, indent=4)


@asynccontextmanager
async def lifespan(app: FastAPI):
    """Initialise la base de données légère et garantit le compte admin initial."""
    init_db()
    ensure_default_admin()
    yield


# Initialisation de l'application FastAPI avec gestionnaire de cycle de vie moderne
app = FastAPI(
    title="DNS Exfiltration Detection Portal",
    description="Plateforme SOC d'analyse forensic DNS et de détection de tunnels et DGA",
    version="1.0.0",
    lifespan=lifespan
)

app.mount("/static", StaticFiles(directory="web/static"), name="static")
templates = Jinja2Templates(directory="web/templates")


def process_pcap_file(file_path: str, original_filename: str) -> int:
    """Exécute l'analyse et enregistre le résultat dans la base de données."""
    try:
        from src.capture import analyze_pcap
        from src.indicators import calculate_ip_statistics
        from src.detection import analyze_dns_traffic
        from src.scoring import evaluate_traffic_risk
        from src.classifier import classify_records, load_classifier

        records = analyze_pcap(file_path, verbose=False)
        analyzed_records, summary = analyze_dns_traffic(records)
        try:
            model = load_classifier()
            analyzed_records = classify_records(analyzed_records, model=model)
        except Exception:
            pass
        ip_stats = calculate_ip_statistics(analyzed_records)
        risk_data = evaluate_traffic_risk(analyzed_records, ip_stats=ip_stats)
    except ImportError:
        # Mode autonome pour la démonstration de l'interface
        analyzed_records = [
            {"request_id": 1, "timestamp": datetime.now().strftime("%H:%M:%S"), "source_ip": "192.168.1.45", "domain": "www.google.com", "record_type": "A", "entropy": 2.45, "threat_type": "Normal", "subdomain_length": 3, "reasons": []},
            {"request_id": 2, "timestamp": datetime.now().strftime("%H:%M:%S"), "source_ip": "192.168.1.45", "domain": "cdn.cloudflare.net", "record_type": "A", "entropy": 2.82, "threat_type": "Normal", "subdomain_length": 3, "reasons": []},
            {"request_id": 3, "timestamp": datetime.now().strftime("%H:%M:%S"), "source_ip": "192.168.1.80", "domain": "a1b2c3d4e5f6.tunnel.exfil-c2.net", "record_type": "TXT", "entropy": 4.12, "threat_type": "Tunnel", "subdomain_length": 12, "reasons": ["Sous-domaine long", "Entropie élevée"]},
        ]
        summary = {
            "total_queries": len(analyzed_records),
            "normal_queries": 2,
            "tunnel_queries": 1,
            "dga_queries": 0,
            "suspicious_queries": 1
        }
        risk_data = {
            "overall": {"global_risk_score": 45, "severity": "Moyen", "highest_risk_ip": "192.168.1.80"},
            "per_ip": {}
        }

    timestamp_str = datetime.now().strftime("%Y%m%d_%H%M%S")
    base_name = f"{os.path.splitext(original_filename)[0]}_{timestamp_str}"
    csv_path = os.path.join("reports", f"{base_name}.csv")
    json_path = os.path.join("reports", f"{base_name}.json")

    generate_csv_report(analyzed_records, csv_path)
    generate_json_report(analyzed_records, summary, risk_data, json_path, pcap_filename=original_filename)

    analysis_id = insert_analysis(
        filename=original_filename,
        summary=summary,
        risk_data=risk_data,
        report_json_path=json_path,
        report_csv_path=csv_path
    )
    return analysis_id


# ============================================================================
# SÉCURITÉ & DÉPENDANCES D'AUTHENTIFICATION
# ============================================================================
def get_current_user_optional(request: Request) -> Optional[str]:
    """Extrait l'utilisateur de la session (si valide)."""
    token = request.cookies.get("session_token")
    return validate_session(token)


def get_current_user_required(request: Request) -> str:
    """Exige une session valide, sinon redirige vers la page de connexion."""
    token = request.cookies.get("session_token")
    username = validate_session(token)
    if not username:
        raise HTTPException(
            status_code=status.HTTP_307_TEMPORARY_REDIRECT,
            headers={"Location": "/login"}
        )
    return username


# ============================================================================
# ROUTES AUTHENTIFICATION
# ============================================================================
@app.get("/login", response_class=HTMLResponse)
def login_page(request: Request):
    """Affiche la page de connexion."""
    if get_current_user_optional(request):
        return RedirectResponse(url="/dashboard", status_code=status.HTTP_302_FOUND)
    return templates.TemplateResponse(request=request, name="login.html", context={"error": None})


@app.post("/login", response_class=HTMLResponse)
def login_submit(request: Request, username: str = Form(...), password: str = Form(...)):
    """Traite la soumission des identifiants."""
    user = authenticate_user(username, password)
    if not user:
        return templates.TemplateResponse(
            request=request,
            name="login.html",
            context={"error": "Identifiant ou mot de passe incorrect."}
        )

    # Création du jeton de session sécurisé
    token = create_session(user["username"])
    response = RedirectResponse(url="/dashboard", status_code=status.HTTP_302_FOUND)
    response.set_cookie(
        key="session_token",
        value=token,
        httponly=True,
        samesite="lax",
        max_age=12 * 3600
    )
    return response


@app.get("/logout")
def logout(request: Request):
    """Déconnecte l'utilisateur et détruit la session."""
    token = request.cookies.get("session_token")
    if token:
        delete_session(token)
    response = RedirectResponse(url="/login", status_code=status.HTTP_302_FOUND)
    response.delete_cookie("session_token")
    return response


# ============================================================================
# ROUTES PRINCIPALES (PROTÉGÉES)
# ============================================================================
@app.get("/")
def root():
    """Redirection de la racine vers le tableau de bord."""
    return RedirectResponse(url="/dashboard", status_code=status.HTTP_302_FOUND)


@app.get("/dashboard", response_class=HTMLResponse)
def dashboard(request: Request, username: str = Depends(get_current_user_required)):
    """Affiche le tableau de bord de surveillance avec métriques et graphiques."""
    analyses = get_all_analyses()
    latest_analysis = analyses[0] if analyses else None

    suspicious_alerts = []
    chart_types = {}

    if latest_analysis and os.path.exists(latest_analysis["report_json_path"]):
        try:
            report_data = load_json_report(latest_analysis["report_json_path"])
            suspicious_alerts = report_data.get("top_suspicious_queries", [])

            # Calcul des types DNS pour le graphique en barres
            for req in report_data.get("detailed_queries", []):
                t = req.get("record_type", "Autre")
                chart_types[t] = chart_types.get(t, 0) + 1
        except Exception as e:
            print(f"[!] Erreur lecture rapport JSON : {e}")

    return templates.TemplateResponse(
        request=request,
        name="dashboard.html",
        context={
            "current_user": username,
            "active_page": "dashboard",
            "latest_analysis": latest_analysis,
            "suspicious_alerts": suspicious_alerts,
            "chart_types_labels": list(chart_types.keys()),
            "chart_types_values": list(chart_types.values())
        }
    )


@app.post("/upload")
async def upload_pcap(
    file: UploadFile = File(...),
    username: str = Depends(get_current_user_required)
):
    """Téléverse un fichier PCAP/PCAPNG et lance l'analyse immédiate."""
    filename_lower = file.filename.lower()
    if not (filename_lower.endswith(".pcap") or filename_lower.endswith(".pcapng")):
        raise HTTPException(
            status_code=400,
            detail="Extension non supportée. Seuls les fichiers .pcap et .pcapng sont acceptés."
        )

    safe_name = os.path.basename(file.filename).replace(" ", "_")
    saved_path = os.path.join("data", "pcap", f"uploaded_{safe_name}")

    try:
        with open(saved_path, "wb") as buffer:
            shutil.copyfileobj(file.file, buffer)
        analysis_id = process_pcap_file(saved_path, file.filename)
        return RedirectResponse(url=f"/analysis/{analysis_id}", status_code=status.HTTP_303_SEE_OTHER)
    except Exception as e:
        print(f"[!] Erreur traitement PCAP : {e}")
        raise HTTPException(status_code=500, detail=f"Erreur lors de l'analyse du fichier PCAP : {e}")





@app.get("/analysis/{analysis_id}", response_class=HTMLResponse)
def view_analysis(
    analysis_id: int,
    request: Request,
    username: str = Depends(get_current_user_required)
):
    """Affiche la table interactive de l'ensemble des requêtes DNS analysées."""
    analysis = get_analysis_by_id(analysis_id)
    if not analysis:
        raise HTTPException(status_code=404, detail="Analyse introuvable.")

    report_data = {}
    queries = []
    if os.path.exists(analysis["report_json_path"]):
        report_data = load_json_report(analysis["report_json_path"])
        queries = report_data.get("detailed_queries", [])

    return templates.TemplateResponse(
        request=request,
        name="analysis.html",
        context={
            "current_user": username,
            "active_page": "analysis",
            "analysis": analysis,
            "queries": queries
        }
    )


@app.get("/history", response_class=HTMLResponse)
def history_page(request: Request, username: str = Depends(get_current_user_required)):
    """Affiche l'historique complet des analyses enregistrées."""
    analyses = get_all_analyses()
    return templates.TemplateResponse(
        request=request,
        name="history.html",
        context={
            "current_user": username,
            "active_page": "history",
            "analyses": analyses
        }
    )


# ============================================================================
# EXPORTATION DES RAPPORTS (CSV & JSON)
# ============================================================================
@app.get("/export/csv/{analysis_id}")
def export_csv(analysis_id: int, username: str = Depends(get_current_user_required)):
    """Téléchargement du rapport CSV."""
    analysis = get_analysis_by_id(analysis_id)
    if not analysis or not os.path.exists(analysis["report_csv_path"]):
        raise HTTPException(status_code=404, detail="Fichier CSV introuvable.")
    return FileResponse(
        path=analysis["report_csv_path"],
        filename=os.path.basename(analysis["report_csv_path"]),
        media_type="text/csv",
        content_disposition_type="attachment"
    )


@app.get("/export/json/{analysis_id}")
def export_json(analysis_id: int, username: str = Depends(get_current_user_required)):
    """Téléchargement du rapport JSON structuré."""
    analysis = get_analysis_by_id(analysis_id)
    if not analysis or not os.path.exists(analysis["report_json_path"]):
        raise HTTPException(status_code=404, detail="Fichier JSON introuvable.")
    return FileResponse(
        path=analysis["report_json_path"],
        filename=os.path.basename(analysis["report_json_path"]),
        media_type="application/json",
        content_disposition_type="attachment"
    )


from web.live_capture import live_capture


@app.post("/api/live/start")
def live_start(username: str = Depends(get_current_user_required)):
    """Démarre la capture DNS en temps réel via Scapy."""
    return JSONResponse(live_capture.start())


@app.post("/api/live/stop")
def live_stop(username: str = Depends(get_current_user_required)):
    """Arrête la capture DNS en temps réel."""
    return JSONResponse(live_capture.stop())


@app.get("/api/live/status")
def live_status(username: str = Depends(get_current_user_required)):
    """Retourne l'état de la capture en temps réel."""
    return JSONResponse(live_capture.status())


@app.get("/api/live/packets")
def live_packets(username: str = Depends(get_current_user_required)):
    """Retourne les paquets DNS capturés en temps réel."""
    return JSONResponse({
        "status": live_capture.status(),
        "records": live_capture.get_records(),
    })


if __name__ == "__main__":
    import uvicorn
    print("\n[+] Lancement du serveur Web DNS SOC sur http://127.0.0.1:8000 ...")
    uvicorn.run("web.app:app", host="127.0.0.1", port=8000, reload=True)
