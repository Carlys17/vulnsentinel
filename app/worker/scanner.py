import os
import asyncio
import logging
from datetime import datetime, timezone

import aiohttp
from sqlalchemy.orm import Session

from app.database import SessionLocal
from app.models.models import WatchedContract, Scan, Alert
from app.services.miner import call_vulnfeed

logger = logging.getLogger("vulnsentinel.worker")

VULNFEED_URL = os.getenv("VULNFEED_URL", "https://carly17.my.id/vulnfeed/v1/analyze")
SCAN_INTERVAL = int(os.getenv("SCAN_INTERVAL_SECONDS", "900"))


async def _scan_one(address: str, chain_id: int, db: Session) -> dict | None:
    """Scan a single contract, save result, check for alertable changes."""
    result = await call_vulnfeed(address, chain_id)

    # Get previous scan for comparison
    prev_scan = (
        db.query(Scan)
        .filter(Scan.address == address)
        .order_by(Scan.created_at.desc())
        .first()
    )

    # Save new scan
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

    # Update watched contract's last_scan_id
    contract = db.query(WatchedContract).filter(
        WatchedContract.address == address,
        WatchedContract.is_active == True,
    ).first()

    if contract:
        contract.last_scan_id = scan.id
        db.commit()

        # Check for alertable changes
        if prev_scan:
            old_score = prev_scan.risk_score or 0
            new_score = scan.risk_score or 0
            risk_change = new_score - old_score

            # Alert on risk increase > 0.1
            if risk_change > 0.1:
                alert = Alert(
                    contract_id=contract.id,
                    scan_id=scan.id,
                    alert_type="risk_change",
                    old_risk_score=old_score,
                    new_risk_score=new_score,
                    message=f"Risk increased from {old_score:.2f} to {new_score:.2f} (+{risk_change:.2f})",
                    sent=False,
                )
                db.add(alert)
                db.commit()
                logger.info(f"Alert: risk_change for {address}: {old_score} -> {new_score}")

            # Alert on new critical findings
            prev_findings = prev_scan.findings or []
            curr_findings = scan.findings or []
            if len(curr_findings) > len(prev_findings):
                new_findings = curr_findings[len(prev_findings):]
                for f in new_findings:
                    severity = ""
                    if isinstance(f, dict):
                        severity = f.get("severity", "").lower()
                    if severity in ("critical", "high"):
                        alert = Alert(
                            contract_id=contract.id,
                            scan_id=scan.id,
                            alert_type="critical_finding",
                            old_risk_score=old_score,
                            new_risk_score=new_score,
                            message=f"New {severity} finding: {f.get('title', f.get('description', str(f))) if isinstance(f, dict) else str(f)}",
                            sent=False,
                        )
                        db.add(alert)
                        db.commit()
                        logger.info(f"Alert: critical_finding for {address}: {severity}")

        # Alert on first scan if risk is already high
        elif scan.risk_score and scan.risk_score >= 0.7:
            alert = Alert(
                contract_id=contract.id,
                scan_id=scan.id,
                alert_type="new_finding",
                new_risk_score=scan.risk_score,
                message=f"Initial scan: risk_score={scan.risk_score:.2f}, rating={scan.rating}",
                sent=False,
            )
            db.add(alert)
            db.commit()

    return {"address": address, "scan_id": scan.id, "risk_score": scan.risk_score}


async def run_background_scanner():
    """Background loop: periodically scan all active watched contracts."""
    logger.info("Background scanner started, interval=%ds", SCAN_INTERVAL)
    while True:
        try:
            db = SessionLocal()
            try:
                contracts = (
                    db.query(WatchedContract)
                    .filter(WatchedContract.is_active == True)
                    .all()
                )
                if not contracts:
                    logger.debug("No active contracts to scan")
                else:
                    logger.info("Scanning %d watched contracts...", len(contracts))
                    for contract in contracts:
                        try:
                            result = await _scan_one(
                                contract.address, contract.chain_id, db
                            )
                            if result:
                                logger.info(
                                    "Scanned %s: risk=%.2f",
                                    result["address"],
                                    result["risk_score"],
                                )
                        except Exception as e:
                            logger.error(
                                "Error scanning %s: %s", contract.address, e
                            )
            finally:
                db.close()
        except Exception as e:
            logger.error("Background scanner error: %s", e)

        await asyncio.sleep(SCAN_INTERVAL)
