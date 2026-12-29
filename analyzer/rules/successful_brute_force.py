"""Regola: brute force riuscito — login riuscito dallo stesso IP subito dopo una raffica di errori."""
import pandas as pd

from analyzer.models import Alert


def check_successful_brute_force(
    df: pd.DataFrame,
    threshold: int = 10,
    window: str = "60s",
    lookback: str = "5min",
) -> list[Alert]:
    failed = df[df["event"] == "ssh_failed"].sort_values("ts")
    success = df[df["event"] == "ssh_success"].sort_values("ts")
    alerts = []
    for ip, group in failed.groupby("ip"):
        rolled = group.rolling(window, on="ts")["user"].count()
        # Errori in corrispondenza dei quali il conteggio e' sopra soglia.
        over = rolled > threshold
        burst_ts = group.loc[over, "ts"]
        burst_counts = rolled[over]
        if burst_ts.empty:
            continue
        for row in success[success["ip"] == ip].itertuples():
            recent = burst_ts.between(row.ts - pd.Timedelta(lookback), row.ts)
            if recent.any():
                peak = int(burst_counts[recent].max())
                alerts.append(Alert(
                    rule="successful_brute_force",
                    severity="critical",
                    ts=row.ts,
                    user=row.user,
                    ip=ip,
                    detail=(f"Login riuscito di '{row.user}' dall'IP {ip} dopo {peak} "
                            f"password fallite in {window} (nei {lookback} precedenti)"),
                ))
                break  # un solo avviso per IP
    return alerts
