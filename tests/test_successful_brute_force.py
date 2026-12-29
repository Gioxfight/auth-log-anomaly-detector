"""Prove della regola successful_brute_force: ogni prova crea da sola i propri dati."""
import json
from datetime import datetime, timedelta

import pandas as pd
from click.testing import CliRunner

from analyzer.cli import main
from analyzer.rules.successful_brute_force import check_successful_brute_force

BASE = datetime(2026, 6, 11, 14, 0, 0)  # fuori dalla fascia 02:00-06:00
ATTACKER = "203.0.113.66"


def ssh_row(event, ts, user, ip):
    return {"ts": ts, "host": "h", "service": "sshd", "event": event,
            "user": user, "ip": ip, "command": None}


def failures(count, start=BASE, step=2, ip=ATTACKER):
    return [ssh_row("ssh_failed", start + timedelta(seconds=i * step), "root", ip)
            for i in range(count)]


def success(ts, user="admin", ip=ATTACKER):
    return ssh_row("ssh_success", ts, user, ip)


def check(rows):
    return check_successful_brute_force(pd.DataFrame(rows))


def scan_json(tmp_path, rows):
    """Scrive le righe in formato auth.log e lancia la CLI su quel file."""
    lines = []
    for i, row in enumerate(rows):
        verb = "Accepted" if row["event"] == "ssh_success" else "Failed"
        lines.append(f"{row['ts']:%b %d %H:%M:%S} server sshd[{1000 + i}]: {verb} password "
                     f"for {row['user']} from {row['ip']} port {40000 + i} ssh2")
    logfile = tmp_path / "auth.log"
    logfile.write_text("\n".join(lines) + "\n", encoding="utf-8")
    result = CliRunner().invoke(main, ["scan", str(logfile), "--year", "2026", "--json"])
    return result.exit_code, json.loads(result.output)


def test_cli_reports_brute_force_and_successful_login(tmp_path):
    rows = failures(30)
    login_ts = rows[-1]["ts"] + timedelta(seconds=10)
    exit_code, alerts = scan_json(tmp_path, rows + [success(login_ts)])

    assert exit_code == 1
    assert sorted(a["rule"] for a in alerts) == ["brute_force", "successful_brute_force"]
    alert = next(a for a in alerts if a["rule"] == "successful_brute_force")
    assert alert["severity"] == "critical"
    assert alert["user"] == "admin"
    assert alert["ip"] == ATTACKER
    assert alert["ts"] == str(login_ts)


def test_cli_silent_when_login_follows_few_failures(tmp_path):
    rows = failures(3)
    login_ts = rows[-1]["ts"] + timedelta(seconds=10)
    exit_code, alerts = scan_json(tmp_path, rows + [success(login_ts)])

    assert exit_code == 0
    assert alerts == []


def test_fires_when_login_is_exactly_five_minutes_after_burst():
    rows = failures(11)
    login_ts = rows[-1]["ts"] + timedelta(minutes=5)
    alerts = check(rows + [success(login_ts)])
    assert [a.ts for a in alerts] == [login_ts]


def test_silent_when_login_is_more_than_five_minutes_after_burst():
    rows = failures(11)
    login_ts = rows[-1]["ts"] + timedelta(minutes=5, seconds=1)
    assert check(rows + [success(login_ts)]) == []


def test_silent_when_login_comes_from_another_ip():
    rows = failures(30)
    login_ts = rows[-1]["ts"] + timedelta(seconds=10)
    assert check(rows + [success(login_ts, ip="10.0.0.5")]) == []


def test_silent_with_exactly_ten_failures_in_window():
    rows = failures(10)
    login_ts = rows[-1]["ts"] + timedelta(seconds=10)
    assert check(rows + [success(login_ts)]) == []


def test_silent_when_login_precedes_burst():
    rows = failures(30)
    assert check([success(BASE - timedelta(seconds=10))] + rows) == []


def test_single_alert_on_first_login_after_burst():
    rows = failures(30)
    end = rows[-1]["ts"]
    logins = [
        success(BASE - timedelta(minutes=1), user="marco"),  # prima della raffica: non conta
        success(end + timedelta(seconds=10), user="admin"),
        success(end + timedelta(seconds=40), user="root"),
        success(end + timedelta(minutes=2), user="admin"),
    ]
    alerts = check(rows + logins)

    assert len(alerts) == 1
    assert alerts[0].rule == "successful_brute_force"
    assert alerts[0].severity == "critical"
    assert alerts[0].ts == end + timedelta(seconds=10)
    assert alerts[0].user == "admin"
    assert alerts[0].ip == ATTACKER


def test_one_alert_for_each_attacking_ip():
    other = "198.51.100.7"
    rows = failures(30) + failures(30, ip=other)
    login_ts = BASE + timedelta(seconds=90)
    alerts = check(rows + [success(login_ts), success(login_ts, ip=other)])
    assert sorted(a.ip for a in alerts) == sorted([ATTACKER, other])
