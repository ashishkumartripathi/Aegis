"""FastAPI application entrypoint."""

from __future__ import annotations

import logging
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from fastapi.staticfiles import StaticFiles

from backend.api.routes import router
from backend.api.sync_routes import router as sync_router
from backend.ingestion.discovery import PathValidationError
from backend.remediation.manager import ApprovalError
from backend.storage.database import Database, default_db_path

logger = logging.getLogger("codeguard")
logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")

FRONTEND_DIST = Path(__file__).resolve().parents[2] / "frontend" / "dist"
ALLOWED_ORIGINS = [
    "http://127.0.0.1:5173",
    "http://localhost:5173",
    "http://127.0.0.1:8000",
    "http://localhost:8000",
    # Tauri v2 serves the bundled UI from these origins on Windows/macOS.
    "http://tauri.localhost",
    "https://tauri.localhost",
    "tauri://localhost",
]


@asynccontextmanager
async def lifespan(app: FastAPI):
    app.state.db = Database(default_db_path())
    logger.info("CodeGuard AI ready (db=%s)", app.state.db.path)
    yield


app = FastAPI(
    title="CodeGuard AI",
    version="0.1.0",
    description=(
        "Local-first, hybrid, explainable Python security intelligence. Deterministic scanners are the only "
        "authority for detection; AI is optional and evidence-grounded."
    ),
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=ALLOWED_ORIGINS,
    allow_credentials=False,
    allow_methods=["GET", "POST", "DELETE", "OPTIONS"],
    allow_headers=["*"],
)


@app.exception_handler(PathValidationError)
async def path_error_handler(_request: Request, exc: PathValidationError) -> JSONResponse:
    return JSONResponse(status_code=400, content={"detail": str(exc), "error": "invalid_target_path"})


@app.exception_handler(ApprovalError)
async def approval_error_handler(_request: Request, exc: ApprovalError) -> JSONResponse:
    return JSONResponse(status_code=409, content={"detail": str(exc), "error": "approval_conflict"})


@app.exception_handler(Exception)
async def unhandled_error_handler(_request: Request, exc: Exception) -> JSONResponse:
    logger.exception("unhandled API error")
    return JSONResponse(
        status_code=500,
        content={"detail": "internal error", "error": type(exc).__name__},
    )


app.include_router(router)
app.include_router(sync_router)


@app.get("/")
def index() -> dict:
    return {
        "name": "CodeGuard AI",
        "docs": "/docs",
        "health": "/api/health",
        "ui": "/app" if FRONTEND_DIST.exists() else "run `npm run dev` in frontend/",
    }


if FRONTEND_DIST.exists():  # serve the built dashboard when it exists
    app.mount("/app", StaticFiles(directory=str(FRONTEND_DIST), html=True), name="ui")
