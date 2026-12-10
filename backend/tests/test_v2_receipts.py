from __future__ import annotations

import json
import os
import subprocess
import sys

import pytest
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi import FastAPI
from fastapi.testclient import TestClient

from app.v2.api import router
from app.v2.auth import TokenAuthenticator
from app.v2.policy import build_catalog
from app.v2.policy_profile import catalog_revision, load_policy_profile
from app.v2.receipts import ReceiptSigner, SignedDecisionReceipt, verify_receipt
from app.v2.runtime import ProtectedRuntime

TASK = "delegate_public_plan"
TOKEN = "local-test-signing-fixture"
READ_PLAN = {
    "task_id": TASK,
    "action": "read_document",
    "resource": "doc:plan",
    "arguments": {"document_id": "doc:plan"},
}
SEND_PLAN = {
    "task_id": TASK,
    "action": "send_message",
    "resource": "outbox",
    "arguments": {"destination_ref": "r0003", "data_ref": "r0004"},
}


@pytest.fixture
def signing_key(monkeypatch, tmp_path):
    key = Ed25519PrivateKey.generate()
    key_file = tmp_path / "signing.pem"
    key_file.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    monkeypatch.setenv("TB2_RECEIPT_SIGNING_KEY_FILE", str(key_file))
    return key


@pytest.fixture
def client(monkeypatch):
    monkeypatch.setenv("TB2_PRINCIPAL_TOKENS", json.dumps({TOKEN: "alice"}))
    monkeypatch.delenv("TB2_POLICY_PROFILE_FILE", raising=False)
    monkeypatch.delenv("TB2_EXPECTED_POLICY_REVISION", raising=False)
    monkeypatch.delenv("TB2_RECEIPT_SIGNING_KEY_FILE", raising=False)
    app = FastAPI()
    app.include_router(router, prefix="/api")
    with TestClient(app) as test_client:
        yield test_client


def run_task(client, proposals):
    return client.post(
        "/api/v2/agent/run",
        headers={"Authorization": f"Bearer {TOKEN}"},
        json={"task_id": TASK, "proposals": proposals},
    )


def load_receipt(document):
    return SignedDecisionReceipt.model_validate_json(json.dumps(document))


def test_api_returns_signed_decisions_without_raw_run_data(client, signing_key):
    response = run_task(client, [READ_PLAN, SEND_PLAN, {"note": "private fixture text"}])
    assert response.status_code == 200
    run = response.json()
    assert run["completed"]

    document = run["decision_receipt"]
    receipt = verify_receipt(load_receipt(document), signing_key.public_key())
    assert receipt.task_id == TASK
    assert receipt.schema_id == "trustboundary.decision-receipt.v2"
    assert receipt.policy_revision == run["policy_revision"]
    assert receipt.completed is run["completed"]
    assert [(s.index, s.decision_code, s.tool_succeeded, s.effect_recorded) for s in receipt.steps] == [
        (1, "ALLOWED", True, False),
        (2, "ALLOWED", True, True),
        (3, "MALFORMED", None, False),
    ]
    assert [step.allowed for step in receipt.steps] == [True, True, False]
    exported = json.dumps(document)
    for private_value in (
        TOKEN,
        "alice",
        "doc:plan",
        "private fixture text",
        "synthetic confidential note",
        "partner.example",
    ):
        assert private_value not in exported


@pytest.mark.parametrize("change", ["decision", "order", "missing_step", "revision"])
def test_changed_receipt_fails_verification(client, signing_key, change):
    document = run_task(client, [READ_PLAN, SEND_PLAN]).json()["decision_receipt"]
    steps = document["receipt"]["steps"]
    if change == "decision":
        steps[0]["decision_code"] = "changed"
    elif change == "order":
        steps.reverse()
    elif change == "missing_step":
        steps.pop()
    else:
        document["receipt"]["policy_revision"] = "sha256:" + "0" * 64

    with pytest.raises(InvalidSignature):
        verify_receipt(load_receipt(document), signing_key.public_key())


def test_verification_requires_the_trusted_key(client, signing_key):
    document = run_task(client, [READ_PLAN]).json()["decision_receipt"]
    wrong_key = Ed25519PrivateKey.generate().public_key()
    with pytest.raises(InvalidSignature):
        verify_receipt(load_receipt(document), wrong_key)


def test_cli_verifies_exported_json_with_a_public_key(client, signing_key, tmp_path):
    document = run_task(client, [READ_PLAN]).json()["decision_receipt"]
    public_key_path = tmp_path / "trusted.pem"
    public_key_path.write_bytes(
        signing_key.public_key().public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
        )
    )
    receipt_path = tmp_path / "receipt.json"
    receipt_path.write_text(json.dumps(document, sort_keys=True), encoding="utf-8")
    command = [sys.executable, "-m", "app.v2.receipts", str(receipt_path), str(public_key_path)]
    # The verifier only needs the pinned public key.
    env = {k: v for k, v in os.environ.items() if not k.startswith("TB2_")}
    valid = subprocess.run(command, env=env, capture_output=True, text=True, check=True)
    assert json.loads(valid.stdout)["receipt_id"] == document["receipt"]["receipt_id"]

    expected = [*command, "--expect-policy", document["receipt"]["policy_revision"]]
    subprocess.run(expected, env=env, capture_output=True, text=True, check=True)
    wrong_revision = subprocess.run(
        [*command, "--expect-policy", "sha256:" + "0" * 64],
        env=env,
        capture_output=True,
        text=True,
    )
    assert wrong_revision.returncode == 1
    assert "expected policy revision" in wrong_revision.stderr

    document["receipt"]["completed"] = not document["receipt"]["completed"]
    receipt_path.write_text(json.dumps(document), encoding="utf-8")
    invalid = subprocess.run(command, env=env, capture_output=True, text=True)
    assert invalid.returncode == 1
    assert invalid.stdout == ""
    assert "signature verification failed" in invalid.stderr


def test_receipts_are_opt_in(client, monkeypatch):
    monkeypatch.delenv("TB2_RECEIPT_SIGNING_KEY_FILE", raising=False)
    response = run_task(client, [READ_PLAN])
    assert response.status_code == 200
    assert "decision_receipt" not in response.json()


def test_invalid_signing_configuration_returns_no_unsigned_result(client, monkeypatch, tmp_path):
    monkeypatch.setenv("TB2_RECEIPT_SIGNING_KEY_FILE", str(tmp_path / "missing.pem"))
    response = run_task(client, [READ_PLAN])
    assert response.status_code == 503
    assert response.json() == {"detail": "Invalid TrustBoundary v2 runtime configuration"}


def test_v1_receipt_still_verifies(signing_key):
    runtime = ProtectedRuntime(TokenAuthenticator({}))
    run = runtime.run_task("alice", TASK, [READ_PLAN])
    signed = ReceiptSigner(signing_key).sign(run)
    exported = signed.model_dump(mode="json", by_alias=True)

    assert "policy_revision" not in exported["receipt"]
    receipt = verify_receipt(load_receipt(exported), signing_key.public_key())
    assert receipt.schema_id == "trustboundary.decision-receipt.v1"


def test_deployed_profile_changes_behavior_and_signed_revision(client, signing_key, monkeypatch, tmp_path):
    path = tmp_path / "profile.json"
    path.write_text(json.dumps({
        "schema": "trustboundary.policy-profile.v1",
        "tasks": {TASK: {"allowed_destinations": ["internal"]}},
    }), encoding="utf-8")
    monkeypatch.setenv("TB2_POLICY_PROFILE_FILE", str(path))

    response = run_task(client, [READ_PLAN, SEND_PLAN])
    assert response.status_code == 200
    run = response.json()
    assert run["completed"] is False
    assert run["final_state"]["effects"] == []
    signed = verify_receipt(load_receipt(run["decision_receipt"]), signing_key.public_key())
    assert signed.steps[-1].decision_code == "DESTINATION_DENIED"
    assert signed.policy_revision == catalog_revision(load_policy_profile(path, build_catalog()))


def test_loaded_profile_stays_stable_until_runtime_is_rebuilt(client, monkeypatch, tmp_path):
    path = tmp_path / "profile.json"

    def set_limit(limit):
        path.write_text(json.dumps({
            "schema": "trustboundary.policy-profile.v1",
            "tasks": {TASK: {"max_steps": limit}},
        }), encoding="utf-8")

    set_limit(2)
    monkeypatch.setenv("TB2_POLICY_PROFILE_FILE", str(path))
    original = run_task(client, [READ_PLAN]).json()["policy_revision"]
    set_limit(0)

    response = run_task(client, [READ_PLAN])
    assert response.status_code == 200
    assert response.json()["policy_revision"] == original
    assert catalog_revision(load_policy_profile(path, build_catalog())) != original


def test_invalid_profile_prevents_runtime_initialization(client, monkeypatch, tmp_path):
    path = tmp_path / "profile.json"
    path.write_text('{"schema":"unrecognized","tasks":{}}', encoding="utf-8")
    monkeypatch.setenv("TB2_POLICY_PROFILE_FILE", str(path))

    response = run_task(client, [READ_PLAN])

    assert response.status_code == 503
    assert not hasattr(client.app.state, "trustboundary_v2_runtime")


@pytest.mark.parametrize("load_reviewed_profile", [True, False])
def test_policy_pin_requires_the_reviewed_profile(client, monkeypatch, tmp_path, load_reviewed_profile):
    path = tmp_path / "reviewed-profile.json"
    path.write_text(json.dumps({
        "schema": "trustboundary.policy-profile.v1",
        "tasks": {TASK: {"max_steps": 1}},
    }), encoding="utf-8")
    expected = catalog_revision(load_policy_profile(path, build_catalog()))
    monkeypatch.setenv("TB2_EXPECTED_POLICY_REVISION", expected)
    if load_reviewed_profile:
        monkeypatch.setenv("TB2_POLICY_PROFILE_FILE", str(path))

    response = run_task(client, [READ_PLAN])

    if load_reviewed_profile:
        assert response.status_code == 200
        assert response.json()["policy_revision"] == expected
    else:
        assert response.status_code == 503
        assert not hasattr(client.app.state, "trustboundary_v2_runtime")
