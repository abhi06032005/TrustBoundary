"""Protected v2 API: the request cannot select identity, role, or policy mode."""

from __future__ import annotations

from threading import Lock
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, ConfigDict, Field

from app.v2.auth import AuthenticationError
from app.v2.policy import GrantError
from app.v2.runtime import ProtectedRuntime, build_runtime_from_environment


router = APIRouter(prefix="/v2/agent", tags=["TrustBoundary 2.0"])
_runtime_init_lock = Lock()


class TaskRunRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    task_id: str = Field(min_length=1, max_length=100)
    proposals: list[Any] = Field(max_length=4)


def get_runtime(request: Request) -> ProtectedRuntime:
    runtime = getattr(request.app.state, "trustboundary_v2_runtime", None)
    if runtime is not None:
        return runtime
    with _runtime_init_lock:
        runtime = getattr(request.app.state, "trustboundary_v2_runtime", None)
        if runtime is None:
            try:
                runtime = build_runtime_from_environment()
            except (OSError, ValueError) as error:
                raise HTTPException(
                    status_code=503, detail="Invalid TrustBoundary v2 runtime configuration"
                ) from error
            request.app.state.trustboundary_v2_runtime = runtime
        return runtime


def authenticated_principal(request: Request, runtime: ProtectedRuntime = Depends(get_runtime)) -> str:
    header = request.headers.get("authorization", "")
    scheme, _, token = header.partition(" ")
    if scheme.lower() != "bearer" or not token.strip():
        raise HTTPException(status_code=401, detail="Bearer token required", headers={"WWW-Authenticate": "Bearer"})
    if not runtime.authenticator.configured:
        raise HTTPException(status_code=503, detail="No local v2 principals are configured")
    try:
        return runtime.authenticator.authenticate(token.strip()).principal_id
    except AuthenticationError:
        raise HTTPException(status_code=401, detail="Invalid bearer token", headers={"WWW-Authenticate": "Bearer"})


@router.post("/run")
def run_task(
    body: TaskRunRequest,
    principal_id: str = Depends(authenticated_principal),
    runtime: ProtectedRuntime = Depends(get_runtime),
) -> dict[str, Any]:
    try:
        result = runtime.run_task(principal_id, body.task_id, body.proposals)
    except ValueError as error:
        raise HTTPException(status_code=422, detail=str(error))
    except GrantError as error:
        raise HTTPException(status_code=403, detail=str(error))
    response = result.model_dump(mode="json")
    response["policy_revision"] = runtime.policy_revision
    if runtime.receipt_signer is not None:
        signed = runtime.receipt_signer.sign(result, policy_revision=runtime.policy_revision)
        response["decision_receipt"] = signed.model_dump(mode="json", by_alias=True)
    return response

