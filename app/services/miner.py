import os
import aiohttp

VULNFEED_URL = os.getenv("VULNFEED_URL", "https://carly17.my.id/vulnfeed/v1/analyze")


async def call_vulnfeed(address: str, chain_id: int = 8453) -> dict:
    """Call the VulnFeed miner to get security analysis for a contract address."""
    try:
        timeout = aiohttp.ClientTimeout(total=30)
        async with aiohttp.ClientSession(timeout=timeout) as session:
            payload = {"address": address}
            async with session.post(VULNFEED_URL, json=payload) as resp:
                if resp.status == 200:
                    return await resp.json()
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
