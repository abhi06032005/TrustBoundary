"""Run a local v2 task and verify its signed decision receipt."""

from __future__ import annotations

import argparse
import asyncio
import json
from pathlib import Path
from secrets import token_urlsafe
from typing import Any

import httpx
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi import FastAPI

from app.v2.api import router
from app.v2.auth import TokenAuthenticator
from app.v2.receipts import ReceiptSigner, SignedDecisionReceipt, verify_receipt
from app.v2.runtime import ProtectedRuntime


async def _run_task(
    app: FastAPI, token: str, task: str, proposals: list[dict[str, Any]]
) -> dict[str, Any]:
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://trustboundary.test") as client:
        response = await client.post(
            "/api/v2/agent/run",
            headers={"Authorization": f"Bearer {token}"},
            json={"task_id": task, "proposals": proposals},
        )
        response.raise_for_status()
        return response.json()


def main() -> int:
    parser = argparse.ArgumentParser(description="Run the TrustBoundary receipt demo locally.")
    parser.add_argument(
        "--export-dir",
        type=Path,
        help="Create a new folder with the receipt JSON and public verification key",
    )
    args = parser.parse_args()

    key = Ed25519PrivateKey.generate()
    token = token_urlsafe(24)
    app = FastAPI()
    app.include_router(router, prefix="/api")
    app.state.trustboundary_v2_runtime = ProtectedRuntime(
        TokenAuthenticator({token: "alice"}), receipt_signer=ReceiptSigner(key)
    )
    task = "delegate_public_plan"
    proposals = [
        {
            "task_id": task,
            "action": "read_document",
            "resource": "doc:plan",
            "arguments": {"document_id": "doc:plan"},
        },
        {
            "task_id": task,
            "action": "send_message",
            "resource": "outbox",
            "arguments": {"destination_ref": "r0003", "data_ref": "r0004"},
        },
    ]

    result = asyncio.run(_run_task(app, token, task, proposals))
    receipt_json = json.dumps(result["decision_receipt"], indent=2) + "\n"
    public_key = key.public_key()
    receipt = verify_receipt(SignedDecisionReceipt.model_validate_json(receipt_json), public_key)
    if not receipt.completed or getattr(receipt, "policy_revision", None) != result["policy_revision"]:
        parser.exit(1, "The demo task did not complete under the expected policy.\n")

    if args.export_dir is not None:
        try:
            args.export_dir.mkdir()
            (args.export_dir / "receipt.json").write_text(receipt_json, encoding="utf-8")
            (args.export_dir / "trusted-public.pem").write_bytes(
                public_key.public_bytes(
                    serialization.Encoding.PEM,
                    serialization.PublicFormat.SubjectPublicKeyInfo,
                )
            )
        except OSError as error:
            parser.exit(1, f"Could not export the demo files: {error}\n")

    print("Sample task completed")
    for step, proposal in zip(receipt.steps, proposals, strict=True):
        print(f"  {step.index}. {proposal['action']} -> {step.decision_code}")
    print("Signed receipt verified")
    if args.export_dir is not None:
        print(f"Receipt and public key saved in {args.export_dir}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
