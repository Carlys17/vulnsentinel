from datetime import datetime, timezone
from sqlalchemy import (
    Column, Integer, String, Float, Text, Boolean, DateTime, ForeignKey, Index, JSON
)
from sqlalchemy.orm import relationship
from app.database import Base


class Scan(Base):
    __tablename__ = "scans"

    id = Column(Integer, primary_key=True, index=True)
    address = Column(String, nullable=False, index=True)
    chain_id = Column(Integer, default=8453, nullable=False)
    risk_score = Column(Float, default=0.0)
    rating = Column(String, default="unknown")
    exploit_probability = Column(Float, default=0.0)
    severity_counts = Column(JSON, default=dict)
    findings = Column(JSON, default=list)
    tool = Column(String, default="vulnfeed")
    summary = Column(Text, default="")
    warnings = Column(JSON, default=list)
    scanned_at = Column(DateTime, nullable=True)
    created_at = Column(DateTime, default=lambda: datetime.now(timezone.utc))


class WatchedContract(Base):
    __tablename__ = "watched_contracts"

    id = Column(Integer, primary_key=True, index=True)
    address = Column(String, unique=True, nullable=False, index=True)
    chain_id = Column(Integer, default=8453, nullable=False)
    last_scan_id = Column(Integer, ForeignKey("scans.id"), nullable=True)
    added_by = Column(String, nullable=True)
    added_at = Column(DateTime, default=lambda: datetime.now(timezone.utc))
    is_active = Column(Boolean, default=True)

    last_scan = relationship("Scan", foreign_keys=[last_scan_id], lazy="joined")
    alerts = relationship("Alert", back_populates="contract", lazy="dynamic")


class Alert(Base):
    __tablename__ = "alerts"

    id = Column(Integer, primary_key=True, index=True)
    contract_id = Column(Integer, ForeignKey("watched_contracts.id"), nullable=False)
    scan_id = Column(Integer, ForeignKey("scans.id"), nullable=False)
    alert_type = Column(String, nullable=False)
    old_risk_score = Column(Float, nullable=True)
    new_risk_score = Column(Float, nullable=True)
    message = Column(Text, default="")
    sent = Column(Boolean, default=False)
    channel = Column(String, nullable=True)
    created_at = Column(DateTime, default=lambda: datetime.now(timezone.utc))

    contract = relationship("WatchedContract", back_populates="alerts")
    scan = relationship("Scan")
