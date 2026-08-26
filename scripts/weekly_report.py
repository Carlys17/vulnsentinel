#!/usr/bin/env python3
"""VulnSentinel — Weekly State of Base Security report generator.

Pulls aggregate stats + watched-contract risk from the VulnSentinel API and
renders a markdown report to stdout (or --out file).

Usage:
  python scripts/weekly_report.py
  python scripts/weekly_report.py --api https://carly17.my.id/vulnsentinel/api/v1 --out report.md
"""
import argparse
import sys
import urllib.request
import json
from datetime import datetime, timezone


def get(api: str, path: str) -> dict:
    url = f"{api}{path}"
    req = urllib.request.Request(url, headers={"Accept": "application/json"})
    with urllib.request.urlopen(req, timeout=30) as r:
        return json.loads(r.read().decode())


def risk_emoji(rs: float) -> str:
    if rs >= 0.7:
        return "🔴"
    if rs >= 0.4:
        return "🟡"
    return "🟢"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--api", default="http://127.0.0.1:8186/api/v1")
    ap.add_argument("--out", default=None, help="write report to this file")
    args = ap.parse_args()

    try:
        stats = get(args.api, "/stats")
    except Exception as e:
        print(f"ERROR fetching stats: {e}", file=sys.stderr)
        sys.exit(1)

    try:
        wl = get(args.api, "/watchlist").get("contracts", [])
    except Exception:
        wl = []

    now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")

    lines = []
    lines.append("# VulnSentinel — State of Base Security")
    lines.append("")
    lines.append(f"_Report generated: {now}_")
    lines.append("")
    lines.append("Powered by the **VulnFeed** miner (Telegraph Protocol). VulnSentinel is a")
    lines.append("post-deploy security intelligence layer for Base — scan any contract,")
    lines.append("watch it, and get alerted on risk changes.")
    lines.append("")
    lines.append("## Network-wide stats")
    lines.append("")
    lines.append(f"- **Total scans run:** {stats.get('total_scans', 0)}")
    lines.append(f"- **Unique contracts scanned:** {stats.get('unique_contracts', 0)}")
    rs = stats.get("avg_risk_score")
    lines.append(f"- **Average risk score:** {rs if rs is not None else 'n/a'}")
    lines.append("")
    lines.append("## Watched contracts")
    lines.append("")
    if not wl:
        lines.append("_No contracts on the watchlist yet._")
    else:
        lines.append("| Contract | Risk | Rating | Findings | Last scanned |")
        lines.append("|----------|------|--------|-----------|--------------|")
        for c in wl:
            ls = c.get("last_scan") or {}
            addr = c["address"]
            short = f"{addr[:6]}…{addr[-4:]}"
            risk = ls.get("risk_score", 0) or 0
            rating = ls.get("rating", "n/a")
            fc = ls.get("findings_count", 0)
            scanned = ls.get("scanned_at", "n/a")
            lines.append(
                f"| `{short}` | {risk_emoji(risk)} {risk:.2f} | {rating} | {fc} | {scanned} |"
            )
    lines.append("")
    lines.append("## How to use")
    lines.append("")
    lines.append("- Scan a contract: `POST /api/v1/scan {\"address\":\"0x…\"}`")
    lines.append("- Watch it: `POST /api/v1/watchlist/add {\"address\":\"0x…\"}`")
    lines.append("- CLI: `npx vulnsentinel scan 0xADDR`")
    lines.append("- Telegram: `/watch 0xADDR`, `/scan 0xADDR`, `/list`")
    lines.append("")
    lines.append("---")
    lines.append("Built by Carly Sipahutar · Telegraph Hackathon Season I")
    lines.append("")

    report = "\n".join(lines)
    if args.out:
        with open(args.out, "w") as f:
            f.write(report)
        print(f"Report written to {args.out}")
    else:
        print(report)


if __name__ == "__main__":
    main()
