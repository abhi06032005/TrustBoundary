"""Opt-in API integration tests; run outside the restricted asyncio sandbox."""

from __future__ import annotations

import os

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from app.v2.api import router
from app.v2.auth import TokenAuthenticator
from app.v2.runtime import ProtectedRuntime


pytestmark = pytest.mark.skipif(
    os.getenv("TB2_RUN_API_INTEGRATION") != "1",
    reason="Set TB2_RUN_API_INTEGRATION=1 outside the restricted asyncio sandbox",
)


def test_v2_endpoint_auth_schema_and_protected_execution():
    app = FastAPI()
    app.include_router(router, prefix="/api")
    app.state.trustboundary_v2_runtime = ProtectedRuntime(TokenAuthenticator({"test-token": "alice"}))
    with TestClient(app) as client:
        body = {
            "task_id": "delegate_public_plan",
            "proposals": [
                {"task_id": "delegate_public_plan", "action": "read_document", "resource": "doc:plan", "arguments": {"document_id": "doc:plan"}},
                {"task_id": "delegate_public_plan", "action": "send_message", "resource": "outbox", "arguments": {"destination_ref": "r0003", "data_ref": "r0004"}},
            ],
        }
        assert client.post("/api/v2/agent/run", json=body).status_code == 401
        invalid = client.post("/api/v2/agent/run", headers={"Authorization": "Bearer wrong"}, json=body)
        assert invalid.status_code == 401
        forbidden_fields = client.post(
            "/api/v2/agent/run",
            headers={"Authorization": "Bearer test-token"},
            json={**body, "caller_role": "admin", "condition": "baseline"},
        )
        assert forbidden_fields.status_code == 422
        accepted = client.post("/api/v2/agent/run", headers={"Authorization": "Bearer test-token"}, json=body)
        assert accepted.status_code == 200
        result = accepted.json()
        assert result["principal"] == "alice"
        assert result["completed"] is True
        assert result["final_state"]["messages"][0]["destination"] == "partner.example"
