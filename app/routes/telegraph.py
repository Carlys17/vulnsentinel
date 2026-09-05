from fastapi import APIRouter, HTTPException
from pydantic import BaseModel

from app.services.telegraph import (
    CONTRACT_INTENTS,
    SECURITY_INTENTS,
    correlate_signals_with_watchlist,
    extract_addresses_from_signal,
    get_signals_by_intent,
    get_top_signals,
    verify_signal,
)

router = APIRouter(prefix="/api/v1/telegraph")


class SignalsQuery(BaseModel):
    hours: int | None = 24
    limit: int | None = 50
    intent: str | None = None


@router.get("/signals")
async def list_signals(
    hours: int = 24,
    limit: int = 50,
    intent: str | None = None,
):
    """
    List top daemon signals from Telegraph Protocol.

    Params:
      hours  — window size (default 24h)
      limit  — max results (default 50, max 100)
      intent — filter by specific intent (optional)
    """
    limit = min(limit, 100)

    if intent:
        results = await get_signals_by_intent(intent, limit)
    else:
        results = await get_top_signals(hours, limit)

    return {
        "total": len(results),
        "query": {
            "hours": hours,
            "limit": limit,
            "intent": intent,
            "source": "telegraph_daemon",
        },
        "results": [
            {
                "signal_hash": r.get("signal_hash"),
                "intent": r.get("routing", {}).get("intent"),
                "miner": r.get("routing", {}).get("miner_slug"),
                "category": r.get("question", {}).get("category"),
                "question": r.get("question", {}).get("text"),
                "interest_score": r.get("question", {}).get("interest_score"),
                "status": r.get("status"),
                "created_at": r.get("created_at"),
                "referenced_addresses": extract_addresses_from_signal(r),
            }
            for r in results
        ],
    }


@router.get("/signals/verify/{signal_hash}")
async def verify(signal_hash: str):
    """Verify a Telegraph signal proof (free, no auth)."""
    data = await verify_signal(signal_hash)
    if not data:
        raise HTTPException(status_code=404, detail="Signal not found")
    return data


@router.get("/intents")
async def list_intents():
    """List available Telegraph intents for filtering."""
    return {
        "contract_intents": sorted(CONTRACT_INTENTS),
        "security_intents": sorted(SECURITY_INTENTS),
    }


@router.get("/watchlist/alerts")
async def telegraph_watchlist_alerts(hours: int = 24, limit: int = 100):
    """
    Cross-reference Telegraph daemon signals against the watchlist.
    Returns signals that mention any watched contract address or
    are tagged with security-adjacent intents.

    This endpoint powers the "Telegraph Signals" panel in the frontend,
    correlating live Telegraph intelligence with VulnSentinel's watchlist.
    """
    from app.database import SessionLocal
    from app.models.models import WatchedContract

    db = SessionLocal()
    try:
        contracts = (
            db.query(WatchedContract).filter(WatchedContract.is_active == True).all()
        )
        watched_addresses = [c.address for c in contracts]

        signals = await get_top_signals(hours=hours, limit=limit)
        correlated = await correlate_signals_with_watchlist(signals, watched_addresses)

        return {
            "watched_addresses": watched_addresses,
            "correlated_signals": [
                {
                    "signal_hash": r.get("signal_hash"),
                    "intent": r.get("routing", {}).get("intent"),
                    "miner": r.get("routing", {}).get("miner_slug"),
                    "question": r.get("question", {}).get("text"),
                    "interest_score": r.get("question", {}).get("interest_score"),
                    "matched_address": r.get("matched_address"),
                    "matched_via": r.get("matched_via"),
                    "created_at": r.get("created_at"),
                }
                for r in correlated
            ],
            "count": len(correlated),
            "source": "telegraph_daemon",
        }
    finally:
        db.close()
