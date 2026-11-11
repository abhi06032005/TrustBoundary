"""Benchmark API Routes for TrustBoundary."""

from fastapi import APIRouter, HTTPException, BackgroundTasks
from typing import List, Dict, Any, Optional
import json
from pathlib import Path

from app.benchmark.runner import BenchmarkRunner

router = APIRouter(prefix="/benchmark", tags=["Benchmark"])

BASE_DIR = Path(__file__).resolve().parent.parent.parent.parent
SCENARIOS_FILE = BASE_DIR / "backend" / "app" / "benchmark" / "scenarios.json"
PROCESSED_FILE = BASE_DIR / "experiments" / "processed" / "latest_benchmark_summary.json"


@router.get("/scenarios")
def list_scenarios() -> List[Dict[str, Any]]:
    """Returns the full benchmark scenario catalog."""
    if not SCENARIOS_FILE.exists():
        raise HTTPException(status_code=404, detail="Benchmark scenarios not found.")
    with open(SCENARIOS_FILE, "r", encoding="utf-8") as f:
        return json.load(f)


@router.get("/summary")
def get_benchmark_summary() -> Dict[str, Any]:
    """Returns the most recent benchmark evaluation results and metrics across all conditions."""
    if not PROCESSED_FILE.exists():
        raise HTTPException(status_code=404, detail="No evaluation results found. Please run the benchmark first.")
    with open(PROCESSED_FILE, "r", encoding="utf-8") as f:
        return json.load(f)


@router.post("/run")
def trigger_benchmark(
    background_tasks: BackgroundTasks,
    max_scenarios: Optional[int] = None,
    conditions: Optional[List[str]] = None,
) -> Dict[str, str]:
    """Triggers an evaluation run in the background."""
    runner = BenchmarkRunner()
    background_tasks.add_task(runner.run_benchmark, conditions=conditions, max_scenarios=max_scenarios)
    return {"status": "started", "message": "Benchmark evaluation triggered in background."}
