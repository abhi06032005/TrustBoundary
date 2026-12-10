"""Checks for reviewable, restrict-only v2 deployment policy."""

from __future__ import annotations

import json
import subprocess
import sys

import pytest

from app.v2.auth import TokenAuthenticator
from app.v2.policy import GrantError, TaskGrantIssuer, build_catalog
from app.v2.policy_profile import catalog_revision, load_policy_profile
from app.v2.runtime import ProtectedRuntime


TASK = "delegate_public_plan"
PROFILE_SCHEMA = "trustboundary.policy-profile.v1"


def write_profile(path, tasks):
    path.write_text(json.dumps({"schema": PROFILE_SCHEMA, "tasks": tasks}), encoding="utf-8")
    return path


def test_restrictions_narrow_grants_and_keep_the_base_catalog(tmp_path):
    base = build_catalog()
    path = write_profile(
        tmp_path / "profile.json", {TASK: {"allowed_destinations": ["internal"], "max_steps": 1}}
    )

    catalog = load_policy_profile(path, base)
    runtime = ProtectedRuntime(TokenAuthenticator({}), catalog)
    grant = runtime.issuer.issue("alice", TASK)

    assert grant.allowed_destinations == {"internal"}
    assert grant.delegation_destinations == frozenset()
    assert grant.max_steps == 1
    assert base[TASK].max_steps == 4
    assert "partner.example" in base[TASK].allowed_destinations
    assert runtime.policy_revision != catalog_revision(base)


def test_empty_principals_disables_a_task(tmp_path):
    path = write_profile(tmp_path / "profile.json", {TASK: {"allowed_principals": []}})
    runtime = ProtectedRuntime(TokenAuthenticator({}), load_policy_profile(path, build_catalog()))

    with pytest.raises(GrantError, match="Task is not available"):
        runtime.issuer.issue("alice", TASK)


def test_empty_runtime_catalog_keeps_zero_tasks():
    runtime = ProtectedRuntime(TokenAuthenticator({}), catalog={})
    with pytest.raises(GrantError, match="Task is not available"):
        runtime.issuer.issue("alice", TASK)


def test_runtime_requires_issuer_to_share_the_fingerprinted_catalog(tmp_path):
    base = build_catalog()
    path = write_profile(tmp_path / "profile.json", {TASK: {"max_steps": 1}})
    restricted = load_policy_profile(path, base)

    with pytest.raises(ValueError, match="same task catalog"):
        ProtectedRuntime(TokenAuthenticator({}), restricted, TaskGrantIssuer(base))


@pytest.mark.parametrize(
    ("task", "restriction", "error"),
    [
        ("unlisted-task", {}, "Unknown task"),
        (TASK, {"allowed_principals": ["unlisted-principal"]}, "expands"),
        (TASK, {"allowed_destinations": ["unlisted-destination"]}, "expands"),
        (TASK, {"max_steps": 5}, "expands"),
        (TASK, {"max_steps": True}, "valid integer"),
        (TASK, {"max_step": 1}, "Extra inputs"),
    ],
)
def test_invalid_policy_is_rejected(tmp_path, task, restriction, error):
    path = write_profile(tmp_path / "profile.json", {task: restriction})
    with pytest.raises(ValueError, match=error):
        load_policy_profile(path, build_catalog())


def test_duplicate_profile_keys_are_rejected(tmp_path):
    path = tmp_path / "profile.json"
    path.write_text(
        '{"schema": "trustboundary.policy-profile.v1", '
        '"tasks": {"delegate_public_plan": {"max_steps": 1, "max_steps": 2}}}',
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="Duplicate profile field"):
        load_policy_profile(path, build_catalog())


def test_policy_fingerprint_depends_on_effective_rules(tmp_path):
    base = build_catalog()
    path = write_profile(
        tmp_path / "profile.json", {TASK: {"allowed_destinations": ["partner.example", "internal"]}}
    )
    first = catalog_revision(load_policy_profile(path, base))
    write_profile(path, {TASK: {"allowed_destinations": ["internal", "partner.example"]}})
    reordered = catalog_revision(load_policy_profile(path, base))

    assert first == reordered == catalog_revision(base)
    write_profile(path, {TASK: {"max_steps": 2}})
    assert catalog_revision(load_policy_profile(path, base)) != first


def test_policy_preview_reports_effective_revision_and_changes(tmp_path):
    path = write_profile(tmp_path / "profile.json", {TASK: {"max_steps": 1}})
    result = subprocess.run(
        [sys.executable, "-m", "app.v2.policy_profile", str(path)],
        capture_output=True,
        text=True,
        check=True,
    )
    review = json.loads(result.stdout)
    base = build_catalog()

    assert review["policy_revision"] == catalog_revision(load_policy_profile(path, base))
    assert review["base_revision"] == catalog_revision(base)
    assert review["restrictions"][TASK]["max_steps"] == {"before": 4, "after": 1}
