"""Registry delle regole: nome -> funzione di check."""
import pandas as pd

from analyzer.models import Alert
from analyzer.rules.brute_force import check_brute_force
from analyzer.rules.dormant_user import check_dormant_user
from analyzer.rules.off_hours import check_off_hours
from analyzer.rules.priv_esc import check_priv_esc
from analyzer.rules.successful_brute_force import check_successful_brute_force

RULES = {
    "brute_force": check_brute_force,
    "off_hours": check_off_hours,
    "dormant_user": check_dormant_user,
    "priv_esc": check_priv_esc,
    "successful_brute_force": check_successful_brute_force,
}


def run_rules(df: pd.DataFrame, names: list[str] | None = None) -> list[Alert]:
    """Esegue le regole richieste (tutte, se names e' None) e aggrega gli alert."""
    selected = names or list(RULES)
    unknown = set(selected) - set(RULES)
    if unknown:
        raise ValueError(
            f"Regole sconosciute: {', '.join(sorted(unknown))}. "
            f"Disponibili: {', '.join(RULES)}"
        )
    alerts: list[Alert] = []
    for name in selected:
        alerts.extend(RULES[name](df))
    return sorted(alerts, key=lambda a: a.ts)
