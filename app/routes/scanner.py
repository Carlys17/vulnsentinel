from datetime import datetime, timezone
from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel
from typing import Optional
from sqlalchemy.orm import Session
from sqlalchemy import func, distinct

from app.database import get_db
from app.models.models import Scan
from app.services.miner import call_vulnfeed

router = APIRouter(prefix="/api/v1")


class ScanRequest(BaseModel):
    address: str
    chain_id: Optional[int] = 8453


@router.get("/health")
async def health():
    return {"status": "ok", "service": "vulnsentinel"}


@router.post("/scan")
async def scan_address(req: ScanRequest, db: Session = Depends(get_db)):
    """Scan a contract address via VulnFeed miner and persist the result."""
    address = req.address.strip().lower()
    chain_id = req.chain_id or 8453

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

    return {
        "scan_id": scan.id,
        "address": address,
        "chain_id": chain_id,
        "risk_score": scan.risk_score,
        "rating": scan.rating,
        "exploit_probability": scan.exploit_probability,
        "severity_counts": scan.severity_counts,
        "findings": scan.findings,
        "tool": scan.tool,
        "summary": scan.summary,
        "warnings": scan.warnings,
        "scanned_at": scan.scanned_at.isoformat() if scan.scanned_at else None,
        "error": result.get("error"),
    }


@router.get("/scan/{address}")
async def get_latest_scan(address: str, db: Session = Depends(get_db)):
    """Get the latest scan for a given address."""
    address = address.strip().lower()
    scan = (
        db.query(Scan)
        .filter(Scan.address == address)
        .order_by(Scan.created_at.desc())
        .first()
    )
    if not scan:
        raise HTTPException(status_code=404, detail="No scan found for this address")

    return {
        "scan_id": scan.id,
        "address": scan.address,
        "chain_id": scan.chain_id,
        "risk_score": scan.risk_score,
        "rating": scan.rating,
        "exploit_probability": scan.exploit_probability,
        "severity_counts": scan.severity_counts,
        "findings": scan.findings,
        "tool": scan.tool,
        "summary": scan.summary,
        "warnings": scan.warnings,
        "scanned_at": scan.scanned_at.isoformat() if scan.scanned_at else None,
        "created_at": scan.created_at.isoformat() if scan.created_at else None,
    }


@router.get("/risk/{address}")
async def get_risk(address: str, db: Session = Depends(get_db)):
    """Public risk lookup — lightweight response for integrations."""
    address = address.strip().lower()
    scan = (
        db.query(Scan)
        .filter(Scan.address == address)
        .order_by(Scan.created_at.desc())
        .first()
    )
    if not scan:
        raise HTTPException(status_code=404, detail="No scan found for this address")

    return {
        "address": scan.address,
        "risk_score": scan.risk_score,
        "rating": scan.rating,
        "last_scanned": scan.scanned_at.isoformat() if scan.scanned_at else None,
        "findings_count": len(scan.findings) if scan.findings else 0,
    }


@router.get("/stats")
async def get_stats(db: Session = Depends(get_db)):
    """Global statistics: total scans, unique contracts, average risk."""
    total_scans = db.query(func.count(Scan.id)).scalar() or 0
    unique_contracts = db.query(func.count(distinct(Scan.address))).scalar() or 0
    avg_risk = db.query(func.avg(Scan.risk_score)).scalar()
    if avg_risk is not None:
        avg_risk = round(float(avg_risk), 2)

    return {
        "total_scans": total_scans,
        "unique_contracts": unique_contracts,
        "avg_risk_score": avg_risk,
    }
