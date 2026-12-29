"""Parser di auth.log: trasforma righe di testo in un DataFrame pandas."""
import re
from datetime import datetime
from pathlib import Path

import pandas as pd

SSH_PATTERN = re.compile(
    r"^(?P<ts>\w{3}\s+\d{1,2}\s[\d:]{8})\s+"
    r"(?P<host>\S+)\s+"
    r"sshd\[\d+\]:\s+"
    r"(?P<event>Accepted|Failed)\s+password\s+for\s+"
    r"(?P<user>\S+)\s+from\s+"
    r"(?P<ip>[\d.]+)\s+port\s+\d+"
)

SUDO_PATTERN = re.compile(
    r"^(?P<ts>\w{3}\s+\d{1,2}\s[\d:]{8})\s+"
    r"(?P<host>\S+)\s+"
    r"sudo:\s+(?P<user>\S+)\s+:\s+.*COMMAND=(?P<command>.+)$"
)


def _parse_ts(raw: str, year: int) -> datetime:
    """Il timestamp syslog non ha l'anno: lo iniettiamo noi."""
    return datetime.strptime(f"{year} {raw}", "%Y %b %d %H:%M:%S")


def parse_line(line: str, year: int) -> dict | None:
    """Una riga di log -> dict, oppure None se la riga non ci interessa."""
    m = SSH_PATTERN.match(line)
    if m:
        return {
            "ts": _parse_ts(m["ts"], year),
            "host": m["host"],
            "service": "sshd",
            "event": "ssh_success" if m["event"] == "Accepted" else "ssh_failed",
            "user": m["user"],
            "ip": m["ip"],
            "command": None,
        }
    m = SUDO_PATTERN.match(line)
    if m:
        return {
            "ts": _parse_ts(m["ts"], year),
            "host": m["host"],
            "service": "sudo",
            "event": "sudo_command",
            "user": m["user"],
            "ip": None,
            "command": m["command"].strip(),
        }
    return None


def _empty_frame() -> pd.DataFrame:
    """Tabella senza righe, con le colonne e i tipi che le regole si aspettano."""
    dtypes = {
        "ts": "datetime64[us]",
        "host": "str",
        "service": "str",
        "event": "category",
        "user": "str",
        "ip": "str",
        "command": "str",
    }
    return pd.DataFrame({name: pd.Series(dtype=dtype) for name, dtype in dtypes.items()})


def parse_file(path: str | Path, year: int | None = None) -> pd.DataFrame:
    """Legge un auth.log e restituisce un DataFrame ordinato per timestamp."""
    year = year or datetime.now().year
    rows = []
    skipped = 0
    for line in Path(path).read_text(encoding="utf-8-sig").splitlines():
        parsed = parse_line(line, year)
        if parsed:
            rows.append(parsed)
        elif line.strip():
            skipped += 1

    if not rows:
        df = _empty_frame()
        df.attrs["skipped_lines"] = skipped
        return df

    df = pd.DataFrame(rows)
    df["event"] = df["event"].astype("category")
    df.attrs["skipped_lines"] = skipped
    return df.sort_values("ts").reset_index(drop=True)
