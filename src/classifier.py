"""
Module de classification Machine Learning pour la détection DNS :
- Normal
- Tunnel (Exfiltration DNS)
- DGA (Domain Generation Algorithm)

Utilise des n-grammes de caractères (TF-IDF) et une Régression Logistique.
"""

import os
import joblib
import pandas as pd
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.pipeline import Pipeline
from sklearn.model_selection import train_test_split
from sklearn.metrics import classification_report, accuracy_score, confusion_matrix

DEFAULT_MODEL_PATH = "models/dns_classifier.joblib"
DEFAULT_DATASET_PATH = "data/datasets/dns_dataset.csv"

_CACHED_MODEL = None


def build_pipeline():
    """
    Crée un pipeline Scikit-Learn associant un vectoriseur n-grammes de caractères
    à une Régression Logistique multi-classes.
    """
    return Pipeline([
        (
            "tfidf",
            TfidfVectorizer(
                analyzer="char",
                ngram_range=(2, 4),
                min_df=2,
                sublinear_tf=True
            )
        ),
        (
            "clf",
            LogisticRegression(
                max_iter=1000,
                C=1.5,
                random_state=42
            )
        )
    ])


def train_classifier(dataset_path=DEFAULT_DATASET_PATH, model_output_path=DEFAULT_MODEL_PATH):
    """
    Entraîne le modèle sur le dataset étiqueté, évalue les performances (80/20 train/test),
    et sauvegarde le modèle entraîné sur disque.
    """
    if not os.path.exists(dataset_path):
        raise FileNotFoundError(f"Dataset introuvable à l'emplacement : {dataset_path}")

    print(f"\n[+] Chargement du dataset depuis : {dataset_path}")
    df = pd.read_csv(dataset_path)

    X = df["domain"].astype(str)
    y = df["label"].astype(str)

    # Découpage 80% entraînement / 20% test avec stratification des classes
    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.20, random_state=42, stratify=y
    )

    print(f"[+] Entraînement du modèle (Train: {len(X_train)}, Test: {len(X_test)})...")
    pipeline = build_pipeline()
    pipeline.fit(X_train, y_train)

    # Évaluation sur le jeu de test
    y_pred = pipeline.predict(X_test)
    acc = accuracy_score(y_test, y_pred)
    report_dict = classification_report(y_test, y_pred, output_dict=True)
    report_text = classification_report(y_test, y_pred)

    print("\n========== RAPPORT D'ÉVALUATION DU MODÈLE ==========")
    print(f"Précision globale (Accuracy) : {acc * 100:.2f}%\n")
    print(report_text)
    print("Matrice de confusion :")
    classes = pipeline.classes_
    print(f"Classes : {list(classes)}")
    print(confusion_matrix(y_test, y_pred, labels=classes))
    print("===================================================\n")

    # Sauvegarde du modèle
    os.makedirs(os.path.dirname(model_output_path), exist_ok=True)
    joblib.dump(pipeline, model_output_path)
    print(f"[+] Modèle sérialisé et sauvegardé dans : {model_output_path}")

    global _CACHED_MODEL
    _CACHED_MODEL = pipeline

    return {
        "accuracy": round(acc, 4),
        "report": report_dict,
        "classes": list(classes)
    }


def load_classifier(model_path=DEFAULT_MODEL_PATH):
    """
    Charge le modèle pré-entraîné depuis le disque. Si absent, le réentraîne automatiquement.
    """
    global _CACHED_MODEL
    if _CACHED_MODEL is not None:
        return _CACHED_MODEL

    if not os.path.exists(model_path):
        print(f"[*] Modèle absent de {model_path}. Lancement de l'entraînement automatique...")
        train_classifier(model_output_path=model_path)

    _CACHED_MODEL = joblib.load(model_path)
    return _CACHED_MODEL


def classify_domain(domain, model=None):
    """
    Prédit la classe d'un domaine unique ('Normal', 'Tunnel', ou 'DGA')
    et retourne les probabilités associées à chaque classe.
    """
    if model is None:
        model = load_classifier()

    clean_domain = str(domain).strip().lower()
    prediction = model.predict([clean_domain])[0]
    probabilities = model.predict_proba([clean_domain])[0]
    classes = list(model.classes_)

    prob_dict = {
        cls: round(float(prob), 4)
        for cls, prob in zip(classes, probabilities)
    }
    confidence = round(float(prob_dict[prediction]), 4)

    return {
        "domain": domain,
        "ml_prediction": prediction,
        "ml_confidence": confidence,
        "ml_probabilities": prob_dict
    }


def classify_records(records, model=None):
    """
    Enrichit une liste de requêtes DNS avec les prédictions du modèle ML.
    """
    if not records:
        return records

    if model is None:
        model = load_classifier()

    domains = [str(r.get("domain", "")).strip().lower() for r in records]
    predictions = model.predict(domains)
    probabilities = model.predict_proba(domains)
    classes = list(model.classes_)

    for i, r in enumerate(records):
        pred = predictions[i]
        prob_dict = {
            cls: round(float(p), 4)
            for cls, p in zip(classes, probabilities[i])
        }
        r["ml_prediction"] = pred
        r["ml_confidence"] = round(float(prob_dict[pred]), 4)
        r["ml_probabilities"] = prob_dict

    return records


if __name__ == "__main__":
    train_classifier()

    test_domains = [
        "www.wikipedia.org",
        "api.github.com",
        "01a4f892bc5e7301d8.tunnel.evilc2.net",
        "7a8f92bd3e91402c89f4172a.dnsc2server.com",
        "vbxzpqlmnk182.com",
        "bdfhjlnprtvxz.info"
    ]

    print("\n=== PRÉDICTIONS DE TEST SUR NOUVEAUX DOMAINES ===")
    for d in test_domains:
        res = classify_domain(d)
        print(f"Domaine : {d:<45} => {res['ml_prediction']:<7} (Confiance: {res['ml_confidence']*100:.1f}%)")
