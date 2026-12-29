# auth-log-anomaly-detector

CLI tool that parses Linux `auth.log` files and detects security anomalies:
SSH brute force (attempted and successful), off-hours logins, dormant accounts
coming back to life, and unexpected privilege escalation.

Built as a portfolio project to explore the detection logic that sits under
every SIEM: parse unstructured logs → structured data → detection rules → alerts.

## Demo

```text
$ analyzer scan fixtures/sample_auth.log --year 2026

                          Anomalie rilevate: 4
┏━━━━━━━━━━━━━━━━━━━━━┳━━━━━━━━━━┳━━━━━━━━━━━━━━┳━━━━━━━━━━━━━┳━━━━━━━━━━━━━━┓
┃ Quando              ┃ Severity ┃ Regola       ┃ Utente      ┃ IP           ┃
┡━━━━━━━━━━━━━━━━━━━━━╇━━━━━━━━━━╇━━━━━━━━━━━━━━╇━━━━━━━━━━━━━╇━━━━━━━━━━━━━━┩
│ 2026-06-11 03:07:00 │ MEDIUM   │ off_hours    │ marco       │ 10.0.0.99    │
│ 2026-06-11 14:23:58 │ HIGH     │ brute_force  │ admin, ...  │ 203.0.113.66 │
│ 2026-06-11 15:30:00 │ MEDIUM   │ dormant_user │ backup      │ 10.0.0.50    │
│ 2026-06-11 16:41:00 │ CRITICAL │ priv_esc     │ anna        │ -            │
└─────────────────────┴──────────┴──────────────┴─────────────┴──────────────┘
```

## Detection rules

| Rule             | Logic                                                              | Severity |
| ---------------- | ------------------------------------------------------------------ | -------- |
| `brute_force`  | >10 failed SSH logins from the same IP within a 60s rolling window | high     |
| `off_hours`    | successful login between 02:00 and 06:00 (configurable)            | medium   |
| `dormant_user` | successful login on an account inactive for >30 days               | medium   |
| `priv_esc`     | `sudo` from a user rarely seen using it (frequency baseline)     | critical |
| `successful_brute_force` | successful login within 5 minutes of >10 failed SSH logins in 60s from the same IP (one alert per IP) | critical |

## Install

```bash
git clone git@github.com:Gioxfight/auth-log-anomaly-detector.git
cd auth-log-anomaly-detector
python -m venv .venv && source .venv/bin/activate   # Windows: .\.venv\Scripts\Activate.ps1
pip install -e .
```

## Usage

```bash
# full scan, human-readable table
analyzer scan /var/log/auth.log

# select rules, machine-readable output
analyzer scan auth.log --rules brute_force,priv_esc --json

# write a Markdown incident report
analyzer scan auth.log --out report.md

# syslog timestamps have no year: pin it for old files
analyzer scan auth_2025.log --year 2025
```

**Exit codes**: `0` = no high/critical alerts, `1` = high/critical alerts found,
`2` = usage error. Designed for cron jobs and CI pipelines:
`analyzer scan auth.log || notify-soc-team`.

## Test data

The repo ships a synthetic, deterministic `auth.log` generator (fixed seed):
~250 lines of realistic office traffic with 4 known attacks injected.

```bash
python fixtures/generate_log.py > fixtures/sample_auth.log
```

Known data → exact assertions: tests verify the tool finds *exactly* the
injected attacks, no false negatives and no false positives on legit noise.

## Tests

```bash
pytest -v   # parser units, rules above/below threshold, CLI end-to-end
```

## Design decisions

- **Rule registry** (`RULES` dict): adding a detection = one file + one dict
  entry. CLI, reports and tests pick it up automatically.
- **pandas over hand-rolled loops**: `groupby(ip)` + `rolling("60s")` expresses
  "many failures from one IP in a short window" exactly as an analyst thinks it.
- **Density, not totals**: 12 failed logins spread over 2 hours are a clumsy
  colleague; 12 in 24 seconds are a script. Rules alert on concentration.
- **One alert per incident**: a 30-attempt brute force produces 1 aggregated
  alert (peak, total, targeted users), not 30 rows of noise.
- **Honest baseline limitation**: `priv_esc` builds its "who normally uses
  sudo" baseline from the same log it analyzes. A long-term intruder would look
  normal. A real SIEM derives baselines from separate historical data.

## Roadmap

- [ ] YAML-configurable rules and thresholds (Sigma-style)
- [ ] GitHub Actions CI
- [ ] GeoIP enrichment for source addresses

## License

MIT — see [LICENSE](LICENSE).
