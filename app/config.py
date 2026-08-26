import os

DATABASE_URL = os.getenv("DATABASE_URL", "postgresql://vulnsentinel:vulnsentinel@localhost:5432/vulnsentinel")
REDIS_URL = os.getenv("REDIS_URL", "redis://localhost:6379/0")
VULNFEED_URL = os.getenv("VULNFEED_URL", "https://carly17.my.id/vulnfeed/v1/analyze")
TELEGRAPH_ONCHAIN_URL = os.getenv("TELEGRAPH_ONCHAIN_URL", "https://carly17.my.id/vulnfeed/v1/analyze")
SECRET_KEY = os.getenv("SECRET_KEY", "vulnsentinel-hackathon-2026-change-me")
SCAN_INTERVAL_SECONDS = int(os.getenv("SCAN_INTERVAL_SECONDS", "900"))  # 15 min
BASE_RPC_URL = os.getenv("BASE_RPC_URL", "https://mainnet.base.org")
