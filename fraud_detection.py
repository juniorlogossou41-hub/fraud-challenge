"""
Défi — Détection de fraude financière.

Vous devez implémenter la fonction `detect_fraud`.
La fonction `load_transactions` vous est FOURNIE (ne la modifiez pas).
"""

import csv
from datetime import datetime


def load_transactions(path):
    """Lit un fichier CSV de transactions et renvoie une liste de dicts."""
    transactions = []
    with open(path, newline="", encoding="utf-8") as f:
        reader = csv.DictReader(f)
        for row in reader:
            transactions.append(_clean_row(row))
    return transactions


def _clean_row(row):
    def get(key):
        v = row.get(key)
        return v.strip() if isinstance(v, str) and v.strip() != "" else None

    amount_raw = get("amount")
    try:
        amount = float(amount_raw) if amount_raw is not None else None
    except ValueError:
        amount = None

    card_raw = get("card_present")
    if card_raw is None:
        card_present = None
    else:
        card_present = card_raw.lower() in ("true", "1", "yes", "oui")

    return {
        "transaction_id": get("transaction_id"),
        "timestamp": get("timestamp"),
        "user_id": get("user_id"),
        "amount": amount,
        "currency": get("currency"),
        "merchant": get("merchant"),
        "country": get("country"),
        "card_present": card_present,
    }


def _parse_timestamp(timestamp):
    if not timestamp:
        return None
    try:
        return datetime.fromisoformat(timestamp.replace("Z", "+00:00"))
    except (ValueError, TypeError):
        return None


def _missing_fields(transaction):
    required = ("transaction_id", "user_id", "amount", "currency", "merchant", "country")
    return [field for field in required if transaction.get(field) is None]


def _amount_vs_history(amount, history):
    amounts = [
        tx["amount"]
        for tx in history
        if tx.get("amount") is not None and tx["amount"] > 0
    ]
    if not amounts or amount is None or amount <= 0:
        return False

    average = sum(amounts) / len(amounts)
    threshold = max(average * 5, average + 50)
    return amount > threshold


def _geo_inconsistency(transaction, history):
    country = transaction.get("country")
    current_ts = _parse_timestamp(transaction.get("timestamp"))
    if not country or not current_ts:
        return False

    for prior in reversed(history):
        prior_country = prior.get("country")
        prior_ts = _parse_timestamp(prior.get("timestamp"))
        if not prior_country or not prior_ts:
            continue
        if prior_country == country:
            break

        hours_apart = abs((current_ts - prior_ts).total_seconds()) / 3600
        if hours_apart <= 2:
            return True
        break

    return False


def _high_frequency(transaction, history):
    current_ts = _parse_timestamp(transaction.get("timestamp"))
    if not current_ts:
        return False

    recent = 0
    for prior in reversed(history):
        prior_ts = _parse_timestamp(prior.get("timestamp"))
        if not prior_ts:
            continue
        minutes_apart = (current_ts - prior_ts).total_seconds() / 60
        if 0 < minutes_apart <= 60:
            recent += 1
        elif minutes_apart > 60:
            break

    return recent >= 5


def detect_fraud(transactions):
    """Analyse une liste de transactions et renvoie un verdict pour chacune.

    Retour : list[dict] avec transaction_id, fraud_score (0-1),
    is_suspicious (bool), reason (str) — un résultat par transaction, même ordre.
    """
    results = []
    history_by_user = {}

    for transaction in transactions:
        transaction_id = transaction.get("transaction_id")
        user_id = transaction.get("user_id")
        amount = transaction.get("amount")
        history = history_by_user.get(user_id, []) if user_id else []

        missing = _missing_fields(transaction)
        signals = []

        if missing:
            signals.append(
                (0.85, f"Champs obligatoires manquants: {', '.join(missing)}")
            )

        if amount is None or amount <= 0:
            signals.append((0.9, "Montant nul ou négatif"))

        if _amount_vs_history(amount, history):
            signals.append((0.9, "Montant très supérieur à l'habitude du client"))

        if _geo_inconsistency(transaction, history):
            signals.append((0.88, "Deux pays différents en trop peu de temps"))

        if _high_frequency(transaction, history):
            signals.append((0.82, "Fréquence de transactions anormalement élevée"))

        if signals:
            fraud_score = max(score for score, _ in signals)
            reason = max(signals, key=lambda item: item[0])[1]
            is_suspicious = True
        else:
            fraud_score = 0.0
            is_suspicious = False
            reason = "Transaction conforme au profil du client"

        results.append(
            {
                "transaction_id": transaction_id,
                "fraud_score": round(float(fraud_score), 2),
                "is_suspicious": is_suspicious,
                "reason": reason,
            }
        )

        if user_id:
            history_by_user.setdefault(user_id, []).append(transaction)

    return results
