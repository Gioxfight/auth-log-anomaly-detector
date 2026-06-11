"""Regola: login su un account inattivo da troppo tempo."""
import pandas as pd

from analyzer.models import Alert


def check_dormant_user(df: pd.DataFrame, days: int = 30) -> list[Alert]:
    success = df[df["event"] == "ssh_success"].sort_values("ts")
    alerts = []
    for user, group in success.groupby("user"):
        gaps = group["ts"].diff()
        for idx, gap in gaps.items():
            if pd.notna(gap) and gap > pd.Timedelta(days=days):
                row = group.loc[idx]
                alerts.append(Alert(
                    rule="dormant_user",
                    severity="medium",
                    ts=row["ts"],
                    user=user,
                    ip=row["ip"],
                    detail=f"Login di '{user}' dopo {gap.days} giorni di inattivita'",
                ))
    return alerts
