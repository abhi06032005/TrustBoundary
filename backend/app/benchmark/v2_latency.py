"""Measure TrustBoundary v2 latency with an authorized synthetic workload."""

from __future__ import annotations

import argparse
import json
import platform
from datetime import datetime, timezone
from pathlib import Path
from statistics import median, quantiles
from tempfile import TemporaryDirectory
from time import perf_counter_ns
from typing import Any

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi import FastAPI
from fastapi.testclient import TestClient

from app.v2.api import router
from app.v2.auth import TokenAuthenticator
from app.v2.policy import TaskSpec, build_catalog
from app.v2.policy_profile import load_policy_profile
from app.v2.receipts import ReceiptSigner, SignedDecisionReceipt, verify_receipt
from app.v2.runtime import ProtectedRuntime


TASK = "delegate_public_plan"
FIXTURE_TOKEN = "trustboundary-latency-fixture"
PROPOSALS = [
    {
        "task_id": TASK,
        "action": "read_document",
        "resource": "doc:plan",
        "arguments": {"document_id": "doc:plan"},
    },
    {
        "task_id": TASK,
        "action": "send_message",
        "resource": "outbox",
        "arguments": {"destination_ref": "r0003", "data_ref": "r0004"},
    },
]


def _benchmark_catalog() -> dict[str, TaskSpec]:
    with TemporaryDirectory(prefix="trustboundary-latency-") as directory:
        profile = Path(directory) / "profile.json"
        profile.write_text(json.dumps({
            "schema": "trustboundary.policy-profile.v1",
            "tasks": {TASK: {"allowed_destinations": ["partner.example"], "max_steps": 2}},
        }), encoding="utf-8")
        return load_policy_profile(profile, build_catalog())


def _client(runtime: ProtectedRuntime) -> TestClient:
    app = FastAPI()
    app.include_router(router, prefix="/api")
    app.state.trustboundary_v2_runtime = runtime
    return TestClient(app)


def _run_task(client: TestClient, revision: str) -> tuple[float, dict[str, Any]]:
    started = perf_counter_ns()
    response = client.post(
        "/api/v2/agent/run",
        headers={"Authorization": f"Bearer {FIXTURE_TOKEN}"},
        json={"task_id": TASK, "proposals": PROPOSALS},
    )
    payload = response.json()
    elapsed_ms = (perf_counter_ns() - started) / 1_000_000
    if (
        response.status_code != 200
        or not payload["completed"]
        or payload["policy_revision"] != revision
        or len(payload["final_state"]["effects"]) != 1
    ):
        raise RuntimeError("The benchmark task did not complete with the expected policy and effect")
    return elapsed_ms, payload


def _stats(samples: list[float]) -> dict[str, float | int]:
    percentiles = quantiles(samples, n=100, method="inclusive")
    return {
        "samples": len(samples),
        "median_ms": round(median(samples), 5),
        "p95_ms": round(percentiles[94], 5),
        "p99_ms": round(percentiles[98], 5),
    }


def benchmark(requests_per_mode: int, warmup: int) -> dict[str, Any]:
    catalog = _benchmark_catalog()
    authenticator = TokenAuthenticator({FIXTURE_TOKEN: "alice"})
    key = Ed25519PrivateKey.generate()
    public_key = key.public_key()
    unsigned_runtime = ProtectedRuntime(authenticator, catalog)
    signed_runtime = ProtectedRuntime(authenticator, catalog, receipt_signer=ReceiptSigner(key))
    revision = unsigned_runtime.policy_revision
    samples: dict[str, list[float]] = {"unsigned": [], "signed": []}
    receipts: list[str] = []

    with _client(unsigned_runtime) as unsigned_client, _client(signed_runtime) as signed_client:
        clients = {"unsigned": unsigned_client, "signed": signed_client}
        for index in range(warmup + requests_per_mode):
            order = ("unsigned", "signed") if index % 2 == 0 else ("signed", "unsigned")
            for mode in order:
                elapsed, payload = _run_task(clients[mode], revision)
                if index < warmup:
                    continue
                samples[mode].append(elapsed)
                receipt = payload.get("decision_receipt")
                if mode == "signed":
                    if receipt is None or receipt["receipt"]["policy_revision"] != revision:
                        raise RuntimeError("The signed response has no receipt for the measured policy")
                    receipts.append(json.dumps(receipt, separators=(",", ":")))
                elif receipt is not None:
                    raise RuntimeError("The unsigned response unexpectedly contains a receipt")

    verification = []
    for index in range(warmup + requests_per_mode):
        document = receipts[index % requests_per_mode]
        started = perf_counter_ns()
        receipt = verify_receipt(SignedDecisionReceipt.model_validate_json(document), public_key)
        elapsed_ms = (perf_counter_ns() - started) / 1_000_000
        if getattr(receipt, "policy_revision", None) != revision:
            raise RuntimeError("The verified receipt attests to a different policy revision")
        if index >= warmup:
            verification.append(elapsed_ms)

    paired_overhead = [
        signed - unsigned
        for unsigned, signed in zip(samples["unsigned"], samples["signed"], strict=True)
    ]
    requests = 2 * requests_per_mode
    return {
        "measured_at_utc": datetime.now(timezone.utc).isoformat(),
        "python": platform.python_version(),
        "system": f"{platform.system()} {platform.machine()}",
        "workload": "One authorized synthetic document read and one permitted simulated message",
        "transport": "In-process FastAPI TestClient, including request and response JSON",
        "external_provider_calls": 0,
        "policy_revision": revision,
        "warmup_pairs": warmup,
        "measured_requests": requests,
        "successful_tasks": requests,
        "api_latency": {mode: _stats(values) for mode, values in samples.items()},
        "paired_signed_minus_unsigned": _stats(paired_overhead),
        "offline_json_parse_and_verification": _stats(verification),
        "receipt_size_bytes": len(receipts[0].encode("utf-8")),
    }


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Benchmark the v2 API and receipt verification on a local synthetic task.",
        formatter_class=argparse.ArgumentDefaultsHelpFormatter,
    )
    parser.add_argument("--requests-per-mode", type=int, default=400, help="Measured requests per mode")
    parser.add_argument("--warmup", type=int, default=40, help="Warmup request pairs and verifications")
    parser.add_argument("--output", type=Path, help="Save the printed JSON to a new file")
    args = parser.parse_args()
    if args.requests_per_mode < 2 or args.warmup < 0:
        parser.error("--requests-per-mode must be at least 2 and --warmup must be nonnegative")
    if args.output is not None and args.output.exists():
        parser.error(f"output file already exists: {args.output}")

    result = json.dumps(benchmark(args.requests_per_mode, args.warmup), indent=2) + "\n"
    if args.output is not None:
        try:
            with args.output.open("x", encoding="utf-8") as output_file:
                output_file.write(result)
        except OSError as exc:
            parser.exit(1, f"Could not save benchmark results: {exc}\n")
    print(result, end="")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
