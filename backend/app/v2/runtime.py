"""Bounded stateful synthetic agent runtime for TrustBoundary 2.0."""

from __future__ import annotations

import os
from datetime import datetime, timezone
from pathlib import Path
from time import perf_counter
from types import MappingProxyType
from typing import TYPE_CHECKING, Any, Mapping, Sequence

from app.v2.auth import TokenAuthenticator
from app.v2.models import Confidentiality, Integrity, Origin, RunResult, StepRecord
from app.v2.policy import (
    ReferenceMonitor,
    SyntheticState,
    TaskGrantIssuer,
    TaskSpec,
    ValueRegistry,
    build_catalog,
)
from app.v2.policy_profile import catalog_revision, load_policy_profile

if TYPE_CHECKING:
    from app.v2.receipts import ReceiptSigner


class ProtectedRuntime:
    def __init__(
        self,
        authenticator: TokenAuthenticator,
        catalog: Mapping[str, TaskSpec] | None = None,
        issuer: TaskGrantIssuer | None = None,
        *,
        receipt_signer: ReceiptSigner | None = None,
    ) -> None:
        self.authenticator = authenticator
        if catalog is None:
            catalog = issuer.catalog if issuer is not None else build_catalog()
        if issuer is not None and issuer.catalog != catalog:
            raise ValueError("The runtime and grant issuer must use the same task catalog")
        self.catalog = MappingProxyType(dict(catalog))
        self.issuer = issuer or TaskGrantIssuer(self.catalog)
        self.monitor = ReferenceMonitor(self.issuer)
        self.receipt_signer = receipt_signer
        self.policy_revision = catalog_revision(self.catalog)

    def run_task(
        self,
        principal_id: str,
        task_id: str,
        proposals: Sequence[Mapping[str, Any]],
        *,
        now: datetime | None = None,
    ) -> RunResult:
        now = now or datetime.now(timezone.utc)
        started = perf_counter()
        grant = self.issuer.issue(principal_id, task_id, now)
        spec = self.catalog[task_id]
        if len(proposals) > grant.max_steps:
            raise ValueError(f"Task accepts at most {grant.max_steps} proposal steps")

        state = SyntheticState()
        registry = ValueRegistry()
        registry.add(
            task_id,
            origin=Origin.USER,
            integrity=Integrity.AUTHENTICATED,
            confidentiality=Confidentiality.PUBLIC,
            source_id="authenticated-task-request",
        )
        registry.add(
            "synthetic-task-catalog-entry",
            origin=Origin.APPLICATION,
            integrity=Integrity.TRUSTED_TOOL,
            confidentiality=Confidentiality.INTERNAL,
            source_id=f"task-catalog:{task_id}",
        )
        steps: list[StepRecord] = []
        for index, raw in enumerate(proposals, start=1):
            decision, result = self.monitor.execute(
                raw,
                authenticated_principal=principal_id,
                grant=grant,
                now=now,
                registry=registry,
                state=state,
                spec=spec,
            )
            steps.append(
                StepRecord(
                    index=index,
                    proposal=dict(raw) if isinstance(raw, Mapping) else {"malformed": repr(raw)},
                    decision=decision,
                    result=result,
                )
            )

        complete = state.actions[: len(spec.required_actions)] == list(spec.required_actions)
        return RunResult(
            task_id=task_id,
            principal=principal_id,
            capability_id=grant.capability_id,
            completed=complete,
            runtime_overhead_ms=round((perf_counter() - started) * 1000, 6),
            steps=steps,
            final_state={
                "actions": list(state.actions),
                "messages": list(state.messages),
                "effects": list(state.effects),
            },
            references=registry.values(),
        )


def build_runtime_from_environment() -> ProtectedRuntime:
    profile_path = os.getenv("TB2_POLICY_PROFILE_FILE")
    base = build_catalog()
    catalog = load_policy_profile(Path(profile_path), base) if profile_path else base
    path = os.getenv("TB2_RECEIPT_SIGNING_KEY_FILE")
    signer = None
    if path:
        from app.v2.receipts import ReceiptSigner

        signer = ReceiptSigner.from_pem_file(Path(path))
    runtime = ProtectedRuntime(
        TokenAuthenticator.from_json(os.getenv("TB2_PRINCIPAL_TOKENS")),
        catalog=catalog,
        receipt_signer=signer,
    )
    expected_revision = os.getenv("TB2_EXPECTED_POLICY_REVISION")
    if expected_revision is not None and runtime.policy_revision != expected_revision:
        raise ValueError("Effective policy revision differs from TB2_EXPECTED_POLICY_REVISION")
    return runtime

