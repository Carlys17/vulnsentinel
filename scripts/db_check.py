"""Ad-hoc DB inspection: scan risk distribution + vulnfeed response shape."""
import os
import sys

sys.path.insert(0, "/root/work/vulnsentinel")
os.environ.setdefault(
    "DATABASE_URL", "postgresql://chainguard:chainguard@localhost:5432/chainguard"
)

from sqlalchemy import text  # noqa: E402
from app.database import SessionLocal  # noqa: E402

db = SessionLocal()
try:
    row = db.execute(
        text(
            "SELECT count(*) total, "
            "count(*) FILTER (WHERE risk_score>0) gt0, "
            "max(risk_score) maxs FROM scans"
        )
    ).first()
    print("scans:", dict(row._mapping))
    print("--- latest 6 ---")
    for r in db.execute(
        text(
            "SELECT address, risk_score, rating, findings, severity_counts "
            "FROM scans ORDER BY scanned_at DESC LIMIT 6"
        )
    ):
        m = r._mapping
        print(
            f"{m['address'][:12]}.. score={m['risk_score']} rating={m['rating']} "
            f"sev={m['severity_counts']} findings={str(m['findings'])[:160]}"
        )
finally:
    db.close()
