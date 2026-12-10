"""Privacy-minimized decision receipts for the protected agent API."""

from __future__ import annotations

import argparse
import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Annotated, Literal
from uuid import UUID, uuid4

from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from pydantic import AwareDatetime, BaseModel, ConfigDict, Field

from app.v2.models import RunResult


class ReceiptStep(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True, strict=True)

    index: Annotated[int, Field(gt=0)]
    decision_code: str
    allowed: bool
    tool_succeeded: bool | None
    effect_recorded: bool


class ReceiptPayload(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True, strict=True)

    receipt_id: UUID
    issued_at: AwareDatetime
    key_id: Annotated[str, Field(pattern=r"^sha256:[a-f0-9]{64}$")]
    task_id: str
    completed: bool
    steps: tuple[ReceiptStep, ...]

    def signing_bytes(self) -> bytes:
        """Encode the versioned receipt model deterministically."""
        return json.dumps(
            self.model_dump(mode="json", by_alias=True),
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
        ).encode("utf-8")


class DecisionReceipt(ReceiptPayload):
    schema_id: Literal["trustboundary.decision-receipt.v1"] = Field(alias="schema")


class RevisionedDecisionReceipt(ReceiptPayload):
    schema_id: Literal["trustboundary.decision-receipt.v2"] = Field(alias="schema")
    policy_revision: Annotated[str, Field(pattern=r"^sha256:[a-f0-9]{64}$")]


class SignedDecisionReceipt(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True, strict=True)

    receipt: Annotated[
        DecisionReceipt | RevisionedDecisionReceipt, Field(discriminator="schema_id")
    ]
    signature: Annotated[str, Field(pattern=r"^[a-f0-9]{128}$")]


def _key_id(key: Ed25519PublicKey) -> str:
    raw = key.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    return "sha256:" + hashlib.sha256(raw).hexdigest()


class ReceiptSigner:
    def __init__(self, key: Ed25519PrivateKey) -> None:
        self._key = key
        self._key_id = _key_id(key.public_key())

    @classmethod
    def from_pem_file(cls, path: Path) -> ReceiptSigner:
        try:
            key = serialization.load_pem_private_key(path.read_bytes(), password=None)
        except (ValueError, TypeError, UnsupportedAlgorithm) as exc:
            raise ValueError("Expected an unencrypted Ed25519 PEM private key") from exc
        if not isinstance(key, Ed25519PrivateKey):
            raise ValueError("Receipt signing requires an Ed25519 private key")
        return cls(key)

    def sign(
        self, result: RunResult, *, policy_revision: str | None = None
    ) -> SignedDecisionReceipt:
        steps = tuple(
            ReceiptStep(
                index=step.index,
                decision_code=step.decision.code,
                allowed=step.decision.allowed,
                tool_succeeded=step.result.success if step.result is not None else None,
                effect_recorded=step.result is not None and step.result.side_effect is not None,
            )
            for step in result.steps
        )
        fields = dict(
            receipt_id=uuid4(),
            issued_at=datetime.now(timezone.utc),
            key_id=self._key_id,
            task_id=result.task_id,
            completed=result.completed,
            steps=steps,
        )
        receipt: DecisionReceipt | RevisionedDecisionReceipt
        if policy_revision is None:
            receipt = DecisionReceipt(schema="trustboundary.decision-receipt.v1", **fields)
        else:
            receipt = RevisionedDecisionReceipt(
                schema="trustboundary.decision-receipt.v2", policy_revision=policy_revision, **fields
            )
        return SignedDecisionReceipt(
            receipt=receipt, signature=self._key.sign(receipt.signing_bytes()).hex()
        )


def verify_receipt(
    signed: SignedDecisionReceipt, public_key: Ed25519PublicKey
) -> DecisionReceipt | RevisionedDecisionReceipt:
    """Verify a receipt against a public key the caller already trusts."""
    if signed.receipt.key_id != _key_id(public_key):
        raise InvalidSignature("Receipt key ID does not match the trusted public key")
    public_key.verify(bytes.fromhex(signed.signature), signed.receipt.signing_bytes())
    return signed.receipt


def main() -> int:
    parser = argparse.ArgumentParser(description="Verify a TrustBoundary receipt offline.")
    parser.add_argument("receipt", type=Path, help="Decision receipt JSON saved from the v2 API")
    parser.add_argument("public_key", type=Path, help="Trusted Ed25519 public key in PEM format")
    parser.add_argument("--expect-policy", help="Require this signed task catalog revision")
    args = parser.parse_args()
    try:
        key = serialization.load_pem_public_key(args.public_key.read_bytes())
        if not isinstance(key, Ed25519PublicKey):
            raise ValueError("Expected an Ed25519 public key")
        signed = SignedDecisionReceipt.model_validate_json(args.receipt.read_bytes())
        receipt = verify_receipt(signed, key)
    except InvalidSignature:
        parser.exit(1, "Receipt signature verification failed.\n")
    except (OSError, ValueError, UnsupportedAlgorithm):
        parser.exit(1, "Could not load the receipt or trusted Ed25519 public key.\n")
    if args.expect_policy is not None and (
        not isinstance(receipt, RevisionedDecisionReceipt)
        or receipt.policy_revision != args.expect_policy
    ):
        parser.exit(1, "The receipt does not attest to the expected policy revision.\n")
    print(json.dumps(receipt.model_dump(mode="json", by_alias=True), indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
