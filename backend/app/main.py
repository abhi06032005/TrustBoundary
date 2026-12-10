"""TrustBoundary FastAPI Application Entrypoint."""

import os
from contextlib import asynccontextmanager
from pathlib import Path
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles

from app.config import settings
from app.database.schema import init_db
from app.api.routes_agent import router as agent_router
from app.api.routes_benchmark import router as benchmark_router
from app.api.routes_policies import router as policies_router
from app.api.routes_provenance import router as provenance_router
from app.api.routes_experiments import router as experiments_router
from app.v2.api import router as v2_agent_router

BASE_DIR = Path(__file__).resolve().parent.parent.parent
PLOTS_DIR = BASE_DIR / "experiments" / "plots"
AUDIT_PLOTS_DIR = BASE_DIR / "research_audit" / "figures"
PLOTS_DIR.mkdir(parents=True, exist_ok=True)


@asynccontextmanager
async def lifespan(app: FastAPI):
    init_db()
    yield


app = FastAPI(
    title=settings.PROJECT_NAME,
    description="Research prototype using heuristic source attribution and selected policy checks before simulated tool execution.",
    version="1.0.0",
    lifespan=lifespan,
)

# Enable CORS for Frontend Development
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Mount Static Plots Directory
app.mount("/static/plots", StaticFiles(directory=str(PLOTS_DIR)), name="plots")
app.mount("/static/audit", StaticFiles(directory=str(AUDIT_PLOTS_DIR)), name="audit-plots")

# Include API Routers
app.include_router(agent_router, prefix=settings.API_V1_STR)
app.include_router(benchmark_router, prefix=settings.API_V1_STR)
app.include_router(policies_router, prefix=settings.API_V1_STR)
app.include_router(provenance_router, prefix=settings.API_V1_STR)
app.include_router(experiments_router, prefix=settings.API_V1_STR)
app.include_router(v2_agent_router, prefix="/api")


@app.get("/health")
def health_check():
    return {
        "status": "healthy",
        "service": settings.PROJECT_NAME,
        "version": "1.0.0",
        "model": settings.GROQ_MODEL,
        "has_api_key": bool(settings.GROQ_API_KEY),
    }

# Mount Frontend Production Build if present
FRONTEND_DIST = BASE_DIR / "frontend" / "dist"
if FRONTEND_DIST.exists():
    app.mount("/", StaticFiles(directory=str(FRONTEND_DIST), html=True), name="frontend")

