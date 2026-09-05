import asyncio
import logging
from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles

from app.database import engine, Base
from app.routes.scanner import router as scanner_router
from app.routes.watchlist import router as watchlist_router
from app.routes.telegraph import router as telegraph_router
from app.routes.public import router as public_router
from app.worker.scanner import run_background_scanner

logger = logging.getLogger("vulnsentinel")
logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(name)s] %(levelname)s: %(message)s")

_worker_task = None


@asynccontextmanager
async def lifespan(app: FastAPI):
    """Startup/shutdown lifecycle."""
    global _worker_task

    # Create all tables
    Base.metadata.create_all(bind=engine)
    logger.info("Database tables ensured")

    # Start background worker
    _worker_task = asyncio.create_task(run_background_scanner())
    logger.info("Background scanner task started")

    yield

    # Shutdown
    if _worker_task:
        _worker_task.cancel()
        try:
            await _worker_task
        except asyncio.CancelledError:
            pass
    logger.info("Background scanner stopped")


app = FastAPI(
    title="VulnSentinel",
    description="Post-Deploy Security Intelligence for Base",
    version="0.1.0",
    lifespan=lifespan,
)

# CORS — allow all origins for hackathon
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Routers
app.include_router(scanner_router)
app.include_router(watchlist_router)
app.include_router(telegraph_router)
app.include_router(public_router)


# Root: serve the landing page
@app.get("/", include_in_schema=False)
async def root():
    return FileResponse("app/static/index.html")
