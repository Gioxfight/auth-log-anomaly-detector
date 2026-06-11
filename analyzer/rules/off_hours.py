"""Regola: login riuscito in orario notturno."""
import pandas as pd

from analyzer.models import Alert


def check_off_hours(df: pd.DataFrame, start_hour: int = 2, end_hour: int = 6) -> list[Alert]:
    success = df[df["event"] == "ssh_success"]
    night = success[(success["ts"].dt.hour >= start_hour) & (success["ts"].dt.hour < end_hour)]
    return [
        Alert(
            rule="off_hours",
            severity="medium",
            ts=row.ts,
            user=row.user,
            ip=row.ip,
            detail=f"Login riuscito alle {row.ts:%H:%M}, dentro la finestra sospetta "
                   f"{start_hour:02d}:00-{end_hour:02d}:00",
        )
        for row in night.itertuples()
    ]
