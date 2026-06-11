"""Regola: brute force SSH — troppi fallimenti dallo stesso IP in poco tempo."""
import pandas as pd

from analyzer.models import Alert


def check_brute_force(df: pd.DataFrame, threshold: int = 10, window: str = "60s") -> list[Alert]:
    failed = df[df["event"] == "ssh_failed"].sort_values("ts")
    alerts = []
    for ip, group in failed.groupby("ip"):
        rolled = group.rolling(window, on="ts")["user"].count()
        peak = int(rolled.max())
        if peak > threshold:
            users = ", ".join(sorted(group["user"].unique()))
            alerts.append(Alert(
                rule="brute_force",
                severity="high",
                ts=group.loc[rolled.idxmax(), "ts"],
                user=users,
                ip=ip,
                detail=(f"{peak} password fallite in {window} dall'IP {ip} "
                        f"(totale {len(group)}) su utenti: {users}"),
            ))
    return alerts
