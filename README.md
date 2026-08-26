# VulnSentinel

Post-deploy security intelligence layer for Base, built on the **VulnFeed** miner
(Telegraph Protocol Hackathon — Season I, Track 3).

Scan any deployed Base contract through VulnFeed and get a structured risk
report: risk score, severity breakdown, per-finding detail, and exploit
probability. Watch contracts and get alerted on risk changes and new critical
findings.

## What it does

- **Public scanner API** — `POST /api/v1/scan {address}` returns risk_score,
  rating, severity_counts, findings, exploit_probability.
- **Watchlist + background worker** — periodically re-scans watched contracts
  and raises alerts on risk increase or new critical/high findings.
- **Telegram bot** — `/watch`, `/scan`, `/list`, `/stop` for live monitoring.
- **CLI** — `vulnsentinel scan 0xADDR [--json]` for local or CI use.
- **GitHub Action** — fail the build if a contract's risk exceeds a threshold.

## Architecture

```
Telegram bot ─┐
CLI ──────────┼─> VulnSentinel API (FastAPI :8186) ─> VulnFeed miner
GitHub Action┘                                 │
                                       Postgres + Redis
                                       background worker (15m)
```

VulnSentinel is a thin, opinionated application layer over the VulnFeed miner.
It does not re-run audit tools itself — it consumes VulnFeed's analysis so the
security data is consistent with what the miner serves.

## Run locally

```bash
python -m venv .venv && source .venv/bin/activate
pip install fastapi "uvicorn[standard]" sqlalchemy psycopg2-binary aiohttp pydantic ujson redis python-telegram-bot
uvicorn app.main:app --reload --port 8186
```

## Deploy (this VPS)

```bash
sudo systemctl enable --now vulnsentinel
sudo nginx -t && sudo systemctl reload nginx
```

## Endpoints

| Method | Path | Description |
|--------|------|-------------|
| GET | `/api/v1/health` | health check |
| POST | `/api/v1/scan` | scan a contract |
| GET | `/api/v1/scan/{address}` | latest scan |
| GET | `/api/v1/risk/{address}` | lightweight risk lookup |
| GET | `/api/v1/stats` | global stats |
| POST | `/api/v1/watchlist/add` | watch a contract |
| GET | `/api/v1/watchlist` | list watched |
| DELETE | `/api/v1/watchlist/{address}` | stop watching |
| GET | `/api/v1/watchlist/alerts/{address}` | alerts for a contract |

Built by Carly Sipahutar · Telegraph Hackathon Season I.
