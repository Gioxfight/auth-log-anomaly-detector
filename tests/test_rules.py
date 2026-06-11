from datetime import datetime, timedelta

import pandas as pd

from analyzer.rules.brute_force import check_brute_force


def ssh_failed_row(ts, user, ip):
    return {"ts": ts, "host": "h", "service": "sshd", "event": "ssh_failed",
            "user": user, "ip": ip, "command": None}


BASE = datetime(2026, 6, 11, 12, 0, 0)


def test_brute_force_fires_above_threshold():
    rows = [ssh_failed_row(BASE + timedelta(seconds=i * 2), "root", "1.2.3.4") for i in range(12)]
    alerts = check_brute_force(pd.DataFrame(rows), threshold=10, window="60s")
    assert len(alerts) == 1
    assert alerts[0].ip == "1.2.3.4"
    assert alerts[0].rule == "brute_force"


def test_brute_force_silent_when_failures_are_spread_out():
    rows = [ssh_failed_row(BASE + timedelta(minutes=i * 10), "root", "1.2.3.4") for i in range(12)]
    assert check_brute_force(pd.DataFrame(rows), threshold=10, window="60s") == []
