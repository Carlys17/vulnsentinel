from datetime import datetime, timezone
from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel
from typing import Optional
from sqlalchemy.orm import Session

from app.database import get_db
from app.models.models import WatchedContract, Scan, Alert
from app.services.miner import call_vulnfeed

router = APIRouter(prefix="/api/v1/watchlist")


class WatchAddRequest(BaseModel):
    address: str
    chain_id: Optional[int] = 8453
    added_by: Optional[str] = "web"
    channel: Optional[str] = None


@router.post("/add")
async def add_to_watchlist(req: WatchAddRequest, db: Session = Depends(get_db)):
    """Add a contract to the watchlist and trigger an immediate scan."""
    address = req.address.strip().lower()
    chain_id = req.chain_id or 8453

    # Check if already watched
    existing = db.query(WatchedContract).filter(WatchedContract.address == address).first()
    if existing:
        if existing.is_active:
            return {
                "message": "Already on watchlist",
                "contract_id": existing.id,
                "address": address,
            }
        else:
            existing.is_active = True
            db.commit()
            db.refresh(existing)

    # Create watchlist entry
    contract = WatchedContract(
        address=address,
        chain_id=chain_id,
        added_by=req.added_by,
    )
    db.add(contract)
    db.commit()
    db.refresh(contract)

    # Trigger immediate scan
    result = await call_vulnfeed(address, chain_id)

    scan = Scan(
        address=address,
        chain_id=chain_id,
        risk_score=result.get("risk_score", 0),
        rating=result.get("rating", "unknown"),
        exploit_probability=result.get("exploit_probability", 0),
        severity_counts=result.get("severity_counts", {}),
        findings=result.get("findings", []),
        tool="vulnfeed",
        summary=result.get("summary", ""),
        warnings=result.get("warnings", []),
        scanned_at=datetime.now(timezone.utc),
    )
    db.add(scan)
    db.commit()
    db.refresh(scan)

    # Link scan to contract
    contract.last_scan_id = scan.id
    db.commit()

    return {
        "contract_id": contract.id,
        "address": address,
        "chain_id": chain_id,
        "added_by": contract.added_by,
        "scan_id": scan.id,
        "risk_score": scan.risk_score,
        "rating": scan.rating,
        "findings": scan.findings,
    }


@router.get("/list")
async def list_watchlist(db: Session = Depends(get_db)):
    """List all active watched contracts with their latest scan result."""
    contracts = db.query(WatchedContract).filter(WatchedContract.is_active == True).all()
    result = []
    for c in contracts:
        entry = {
            "contract_id": c.id,
            "address": c.address,
            "chain_id": c.chain_id,
            "added_by": c.added_by,
            "added_at": c.added_at.isoformat() if c.added_at else None,
        }
        if c.last_scan:
            entry["last_scan"] = {
                "scan_id": c.last_scan.id,
                "risk_score": c.last_scan.risk_score,
                "rating": c.last_scan.rating,
                "findings_count": len(c.last_scan.findings) if c.last_scan.findings else 0,
                "scanned_at": c.last_scan.scanned_at.isoformat() if c.last_scan.scanned_at else None,
            }
        else:
            entry["last_scan"] = None
        result.append(entry)

    return {"contracts": result, "count": len(result)}


@router.delete("/{address}")
async def remove_from_watchlist(address: str, db: Session = Depends(get_db)):
    """Soft-delete: set contract as inactive."""
    address = address.strip().lower()
    contract = db.query(WatchedContract).filter(WatchedContract.address == address).first()
    if not contract:
        raise HTTPException(status_code=404, detail="Contract not found in watchlist")

    contract.is_active = False
    db.commit()
    return {"message": "Removed from watchlist", "address": address}


@router.get("/alerts/{address}")
async def get_alerts(address: str, db: Session = Depends(get_db)):
    """List alerts for a watched contract."""
    address = address.strip().lower()
    contract = db.query(WatchedContract).filter(WatchedContract.address == address).first()
    if not contract:
        raise HTTPException(status_code=404, detail="Contract not found")

    alerts = (
        db.query(Alert)
        .filter(Alert.contract_id == contract.id)
        .order_by(Alert.created_at.desc())
        .limit(50)
        .all()
    )

    return {
        "address": address,
        "alerts": [
            {
                "alert_id": a.id,
                "alert_type": a.alert_type,
                "old_risk_score": a.old_risk_score,
                "new_risk_score": a.new_risk_score,
                "message": a.message,
                "sent": a.sent,
                "channel": a.channel,
                "created_at": a.created_at.isoformat() if a.created_at else None,
            }
            for a in alerts
        ],
        "count": len(alerts),
    }
