"""Regola: sudo da un utente che normalmente non lo usa."""
import pandas as pd

from analyzer.models import Alert


def check_priv_esc(df: pd.DataFrame, baseline_min: int = 3) -> list[Alert]:
    sudo = df[df["event"] == "sudo_command"]
    counts = sudo["user"].value_counts()
    rare_users = counts[counts < baseline_min].index
    return [
        Alert(
            rule="priv_esc",
            severity="critical",
            ts=row.ts,
            user=row.user,
            ip=None,
            detail=f"sudo inatteso da '{row.user}' (visto solo {counts[row.user]} volte "
                   f"nel log): COMMAND={row.command}",
        )
        for row in sudo[sudo["user"].isin(rare_users)].itertuples()
    ]
