from pathlib import Path

from click.testing import CliRunner

from analyzer.cli import main

FIXTURE = Path(__file__).parent.parent / "fixtures" / "sample_auth.log"


def test_scan_finds_exactly_the_injected_attacks():
    result = CliRunner().invoke(main, ["scan", str(FIXTURE), "--year", "2026", "--json"])
    assert result.exit_code == 1          # c'e' un alert critical
    assert result.output.count('"rule"') == 4


def test_unknown_rule_fails_with_clear_message():
    result = CliRunner().invoke(main, ["scan", str(FIXTURE), "--rules", "brute_forse"])
    assert result.exit_code == 2
    assert "Regole sconosciute" in result.output
