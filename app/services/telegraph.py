"""
Telegraph Protocol integration for VulnSentinel.
Fetches daemon signals and optional Engine queries to correlate with watched contracts.

Daemon feed: free, unauthenticated GET
  https://devnode.telegraphprotocol.com/daemon/api/questions/top?since_hours=24&limit=50
  https://devnode.telegraphprotocol.com/daemon/api/questions?intent=ONCHAIN_TX_LOOKUP&limit=20

Engine ask: requires USDC escrow + x402 payment
  https://devnode.telegraphprotocol.com/engine/v1/ask
  Returns 402 Payment Required without payment header.

Signal verify: free
  GET https://devnode.telegraphprotocol.com/engine/v1/signal/{hash}
"""

import logging
import os
from datetime import datetime, timezone

import httpx

logger = logging.getLogger("vulnsentinel.telegraph")

DAEMON_BASE = os.getenv("TELEGRAPH_DAEMON", "https://devnode.telegraphprotocol.com")
ENGINE_BASE = os.getenv("TELEGRAPH_ENGINE", "https://devnode.telegraphprotocol.com")

# Intents that signal on-chain contract activity
CONTRACT_INTENTS = {
    "ONCHAIN_TX_LOOKUP",
    "WALLET_BALANCE_CHECK",
    "TOKEN_HOLDER_COUNT",
    "TVL_LOOKUP",
    "GAS_PRICE",
    "CRYPTO_PRICE",
    "FRAUD_DETECTION",
}
# Intents for security-adjacent signals
SECURITY_INTENTS = {
    "URL_SCAN",
    "CVE_LOOKUP",
    "SSL_VERIFICATION",
    "FRAUD_DETECTION",
}

# Cache daemon responses for DAEMON_TTL seconds
_cache: dict = {}
_CACHE_TTL = int(os.getenv("TELEGRAPH_DAEMON_TTL", "300"))


async def get_top_signals(hours: int = 24, limit: int = 50) -> list[dict]:
    """Fetch top daemon signals from the last N hours (free, no auth)."""
    cache_key = f"top:{hours}:{limit}"
    now = datetime.now(timezone.utc)

    if cache_key in _cache:
        entry = _cache[cache_key]
        if (now - entry["ts"]).total_seconds() < _CACHE_TTL:
            logger.debug("Cache hit for %s", cache_key)
            return entry["data"]

    url = f"{DAEMON_BASE}/daemon/api/questions/top"
    params = {"since_hours": hours, "limit": limit, "order": "desc"}
    try:
        async with httpx.AsyncClient(timeout=20.0) as client:
            resp = await client.get(url, params=params)
            resp.raise_for_status()
            data = resp.json()
    except httpx.HTTPError as e:
        logger.warning("Failed to fetch daemon signals: %s", e)
        if cache_key in _cache:
            return _cache[cache_key]["data"]
        return []

    results = data.get("results", [])
    _cache[cache_key] = {"data": results, "ts": now}
    logger.info("Fetched %d daemon signals (total=%s)", len(results), data.get("total"))
    return results


async def get_signals_by_intent(intent: str, limit: int = 20) -> list[dict]:
    """Fetch signals for a specific intent (free, no auth)."""
    cache_key = f"intent:{intent}:{limit}"
    now = datetime.now(timezone.utc)

    if cache_key in _cache:
        entry = _cache[cache_key]
        if (now - entry["ts"]).total_seconds() < _CACHE_TTL:
            return entry["data"]

    url = f"{DAEMON_BASE}/daemon/api/questions"
    params = {
        "intent": intent.upper(),
        "limit": limit,
        "sort": "recent",
        "order": "desc",
    }
    try:
        async with httpx.AsyncClient(timeout=20.0) as client:
            resp = await client.get(url, params=params)
            resp.raise_for_status()
            data = resp.json()
    except httpx.HTTPError as e:
        logger.warning("Failed to fetch signals for intent %s: %s", intent, e)
        if cache_key in _cache:
            return _cache[cache_key]["data"]
        return []

    results = data.get("results", [])
    _cache[cache_key] = {"data": results, "ts": now}
    return results


def extract_addresses_from_signal(signal: dict) -> list[str]:
    """Extract contract addresses from a daemon signal question text."""
    import re

    text = signal.get("question", {}).get("text", "")
    # Match common EVM address patterns
    addresses = re.findall(r"\b(0x[a-fA-F0-9]{40})\b", text)
    return list({a.lower() for a in addresses})


async def correlate_signals_with_watchlist(
    signals: list[dict],
    watched_addresses: list[str],
) -> list[dict]:
    """
    Cross-reference daemon signals against the watchlist.
    Returns signals that mention any watched contract address.
    """
    watched = {a.lower() for a in watched_addresses}
    hits = []

    for sig in signals:
        # Also include signals that directly reference watched contracts
        for addr in extract_addresses_from_signal(sig):
            addr_lc = addr.lower() if isinstance(addr, str) else addr
            if addr_lc in watched:
                sig["matched_address"] = addr_lc
                sig["matched_via"] = "address_reference"
                hits.append(sig)
                break

        # Include all security-adjacent signals regardless (broader context)
        intent = (sig.get("routing", {}).get("intent") or "").upper()
        if intent in SECURITY_INTENTS:
            sig["matched_via"] = "security_intent"
            hits.append(sig)

    return hits


async def verify_signal(signal_hash: str) -> dict | None:
    """Verify a signal's proof (free, no auth)."""
    url = f"{ENGINE_BASE}/engine/v1/signal/{signal_hash}"
    try:
        async with httpx.AsyncClient(timeout=15.0) as client:
            resp = await client.get(url)
            if resp.status_code == 200:
                return resp.json()
    except httpx.HTTPError as e:
        logger.warning("Failed to verify signal %s: %s", signal_hash[:16], e)
    return None


async def engine_ask_with_payment(
    query: str,
    payment_payload: str,  # base64-encoded x402 payment
) -> dict:
    """
    Make a paid Engine query.
    payment_payload = base64-encoded x402 payment proof from @x402/fetch.
    Returns 200 with result or raises on failure.
    """
    url = f"{ENGINE_BASE}/engine/v1/ask"
    headers = {
        "Content-Type": "application/json",
        "PAYMENT-SIGNATURE": payment_payload,
    }
    payload = {"query": query}
    async with httpx.AsyncClient(timeout=30.0) as client:
        resp = await client.post(url, json=payload, headers=headers)
        if resp.status_code == 402:
            raise httpx.HTTPStatusError(
                "Payment required", request=resp.request, response=resp
            )
        resp.raise_for_status()
        return resp.json()
