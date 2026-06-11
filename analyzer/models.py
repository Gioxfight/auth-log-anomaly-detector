"""Modello dati per gli alert prodotti dalle regole."""
from dataclasses import dataclass
from datetime import datetime


@dataclass
class Alert:
    rule: str           # quale regola ha scattato
    severity: str       # "low" | "medium" | "high" | "critical"
    ts: datetime        # quando e' avvenuto l'evento sospetto
    user: str | None
    ip: str | None
    detail: str         # spiegazione leggibile per l'analista
