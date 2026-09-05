"""Normalise stored risk_score: VulnFeed returns 0-100, DB was saved raw.
   After call_vulnfeed fix, risk_score should be 0-1 everywhere.
   This script converts existing rows that were saved with the old (unnormalised) scale."""
import os, sys
sys.path.insert(0, "/root/work/vulnsentinel")
os.environ.setdefault(
    "DATABASE_URL", "postgresql://chainguard:chainguard@localhost:5432/chainguard"
)
from sqlalchemy import text
from app.database import SessionLocal

db = SessionLocal()
try:
    # Identify which rows need fixing: stored value > 1 (raw 0-100 scale)
    rows = db.execute(
        text(
            "SELECT id, address, risk_score FROM scans WHERE risk_score > 1.0"
        )
    ).fetchall()
    print(f"Rows with unnormalised risk_score (>1.0): {len(rows)}")
    for r in rows:
        m = r._mapping
        print(f"  id={m['id']} addr={m['address'][:12]}.. score={m['risk_score']} -> {round(m['risk_score']/100,3)}")

    if rows:
        updated = db.execute(
            text(
                "UPDATE scans SET risk_score = round((risk_score / 100.0)::numeric, 3) "
                "WHERE risk_score > 1.0 RETURNING id, address, risk_score"
            )
        ).fetchall()
        db.commit()
        print(f"Normalised {len(updated)} rows")
        for r in updated:
            m = r._mapping
            print(f"  {m['address'][:12]}.. -> {m['risk_score']}")
    else:
        print("Nothing to normalise — DB already correct.")
finally:
    db.close()
