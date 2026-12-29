"""Log vuoti o senza righe riconosciute: nessun errore e nessuna anomalia."""
import json

import pandas as pd
import pytest
from click.testing import CliRunner

from analyzer.cli import main
from analyzer.parser import parse_file

COLUMNS = ["ts", "host", "service", "event", "user", "ip", "command"]
RULE_NAMES = [
    "brute_force",
    "off_hours",
    "dormant_user",
    "priv_esc",
    "successful_brute_force",
]
NO_ALERTS = "Nessuna anomalia rilevata."

# Due righe non riconosciute, separate da righe bianche che non vanno contate.
UNRECOGNIZED = (
    "Jun 11 09:16:02 webserver CRON[123]: pam_unix(cron:session): session opened for user root\n"
    "\n"
    "   \n"
    "questa non e' una riga di auth.log\n"
)


@pytest.fixture(params=[("", 0), (UNRECOGNIZED, 2)], ids=["vuoto", "non_riconosciute"])
def log_and_skipped(request, tmp_path):
    """Percorso del log e numero atteso di righe saltate."""
    content, skipped = request.param
    path = tmp_path / "auth.log"
    path.write_text(content, encoding="utf-8")
    return path, skipped


@pytest.fixture
def logfile(log_and_skipped):
    return log_and_skipped[0]


def test_parse_file_returns_typed_empty_frame(log_and_skipped):
    path, skipped = log_and_skipped
    df = parse_file(path, year=2026)
    assert len(df) == 0
    assert list(df.columns) == COLUMNS
    assert pd.api.types.is_datetime64_any_dtype(df["ts"])
    assert isinstance(df["event"].dtype, pd.CategoricalDtype)
    assert df.attrs["skipped_lines"] == skipped


def test_scan_reports_no_anomalies(logfile):
    result = CliRunner().invoke(main, ["scan", str(logfile), "--year", "2026"])
    assert result.exit_code == 0
    assert NO_ALERTS in result.output


def test_scan_json_is_empty_list(logfile):
    result = CliRunner().invoke(main, ["scan", str(logfile), "--year", "2026", "--json"])
    assert result.exit_code == 0
    assert json.loads(result.output) == []


@pytest.mark.parametrize("rule", RULE_NAMES)
def test_scan_single_rule_reports_no_anomalies(logfile, rule):
    result = CliRunner().invoke(main, ["scan", str(logfile), "--year", "2026", "--rules", rule])
    assert result.exit_code == 0
    assert NO_ALERTS in result.output
