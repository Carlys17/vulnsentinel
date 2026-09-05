import os
import aiohttp

VULNFEED_URL = os.getenv("VULNFEED_URL", "https://carly17.my.id/vulnfeed/v1/analyze")


async def call_vulnfeed(address: str, chain_id: int = 8453) -> dict:
    """Call the VulnFeed miner to get security analysis for a contract address.

    VulnFeed returns risk_score on a 0-100 scale; we normalise it to 0-1
    so the rest of VulnSentinel (alert thresholds, riskClass, etc.) stays
    consistent.  exploit_probability is already 0-1 and passes through.
    """
    try:
        timeout = aiohttp.ClientTimeout(total=30)
        async with aiohttp.ClientSession(timeout=timeout) as session:
            payload = {"address": address}
            async with session.post(VULNFEED_URL, json=payload) as resp:
                if resp.status == 200:
                    result = await resp.json()
                    # Normalise 0-100 → 0-1 so callers can treat risk_score as 0-1.
                    raw = result.get("risk_score", 0)
                    result["risk_score"] = round(raw / 100.0, 3) if raw else 0.0
                    return result
                else:
                    text = await resp.text()
                    return {
                        "error": f"VulnFeed returned {resp.status}: {text}",
                        "risk_score": 0,
                        "rating": "error",
                    }
    except Exception as e:
        return {
            "error": str(e),
            "risk_score": 0,
            "rating": "error",
        }
