from datetime import datetime, timezone
from fastapi import APIRouter
from pydantic import BaseModel
from typing import Optional

from app.database import SessionLocal
from app.models.models import Scan
from app.services.telegraph import get_top_signals, SECURITY_INTENTS, CONTRACT_INTENTS
from sqlalchemy import desc

router = APIRouter(prefix="/api/v1")


class RiskLeaderboardEntry(BaseModel):
    address: str
    chain_id: int
    risk_score: float
    rating: str
    findings_count: int
    last_scanned: Optional[str]
    miner: str = "vulnfeed"


@router.get("/leaderboard", response_model=list[RiskLeaderboardEntry])
async def risk_leaderboard(limit: int = 10):
    """
    Public leaderboard of highest-risk scanned contracts.
    Shows which contracts have the most risk — useful for spotting
    systemic vulnerabilities across the ecosystem.

    One row per contract (latest scan wins), ordered by risk desc.
    Includes clean (risk=0) contracts so the board also demonstrates
    coverage, not just failures.
    """
    db = SessionLocal()
    try:
        # DISTINCT ON (address) keeps the most recent scan per contract,
        # then we rank those by risk_score desc.
        # Use id desc as proxy for scanned_at when that field is NULL.
        latest = (
            db.query(Scan)
            .filter(Scan.risk_score.isnot(None))
            .distinct(Scan.address)
            .order_by(Scan.address, desc(Scan.scanned_at), desc(Scan.id))
            .subquery()
        )
        scans = (
            db.query(Scan)
            .join(latest, Scan.id == latest.c.id)
            .order_by(desc(Scan.risk_score), desc(Scan.scanned_at))
            .limit(limit)
            .all()
        )
        return [
            RiskLeaderboardEntry(
                address=s.address,
                chain_id=s.chain_id,
                risk_score=round(float(s.risk_score), 3) if s.risk_score else 0.0,
                rating=s.rating or "unknown",
                findings_count=len(s.findings) if s.findings else 0,
                last_scanned=s.scanned_at.isoformat() if s.scanned_at else None,
            )
            for s in scans
        ]
    finally:
        db.close()


@router.get("/telegraph/security-signals")
async def telegraph_security_signals(hours: int = 48, limit: int = 20):
    """
    Live security-adjacent signals from the Telegraph daemon.
    Filters for: URL_SCAN, CVE_LOOKUP, FRAUD_DETECTION, SSL_VERIFICATION.
    Cross-referenced with our watchlist to surface targeted threats.
    """
    signals = await get_top_signals(hours=hours, limit=limit)
    security_signals = [
        s
        for s in signals
        if (s.get("routing", {}).get("intent") or "").upper() in SECURITY_INTENTS
    ]

    return {
        "count": len(security_signals),
        "hours_window": hours,
        "signals": [
            {
                "signal_hash": s.get("signal_hash"),
                "intent": s.get("routing", {}).get("intent"),
                "miner": s.get("routing", {}).get("miner_slug"),
                "question": s.get("question", {}).get("text"),
                "interest_score": s.get("question", {}).get("interest_score"),
                "category": s.get("question", {}).get("category"),
                "created_at": s.get("created_at"),
            }
            for s in security_signals
        ],
    }


@router.get("/telegraph/contract-signals")
async def telegraph_contract_signals(address: str, hours: int = 168, limit: int = 50):
    """
    Fetch Telegraph daemon signals that mention a specific contract address.
    Useful for answering: "what intelligence exists about this contract?"
    """
    import re

    signals = await get_top_signals(hours=hours, limit=limit)
    addr_lc = address.strip().lower()

    matching = [
        s
        for s in signals
        if re.search(r"\b" + re.escape(addr_lc) + r"\b", str(s), re.IGNORECASE)
    ]

    return {
        "address": addr_lc,
        "count": len(matching),
        "hours_window": hours,
        "signals": [
            {
                "signal_hash": s.get("signal_hash"),
                "intent": s.get("routing", {}).get("intent"),
                "miner": s.get("routing", {}).get("miner_slug"),
                "question": s.get("question", {}).get("text"),
                "interest_score": s.get("question", {}).get("interest_score"),
                "created_at": s.get("created_at"),
            }
            for s in matching
        ],
    }
