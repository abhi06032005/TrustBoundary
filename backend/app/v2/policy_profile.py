"""Validate and review deployment restrictions for the built-in task catalog."""

from __future__ import annotations

import argparse
import hashlib
import json
from dataclasses import replace
from pathlib import Path
from typing import Annotated, Literal, Mapping

from pydantic import BaseModel, ConfigDict, Field

from app.v2.policy import TaskSpec, build_catalog


class TaskRestriction(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    allowed_principals: list[str] | None = None
    allowed_destinations: list[str] | None = None
    max_steps: Annotated[int, Field(ge=0)] | None = None


class PolicyProfile(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    schema_id: Literal["trustboundary.policy-profile.v1"] = Field(alias="schema")
    tasks: dict[str, TaskRestriction]


def _unique_fields(pairs: list[tuple[str, object]]) -> dict[str, object]:
    fields: dict[str, object] = {}
    for key, value in pairs:
        if key in fields:
            raise ValueError(f"Duplicate profile field: {key!r}")
        fields[key] = value
    return fields


def _narrow_set(
    original: frozenset[str], requested: list[str] | None, path: str
) -> frozenset[str]:
    if requested is None:
        return original
    restricted = frozenset(requested)
    if not restricted <= original:
        raise ValueError(f"{path} expands the built-in policy")
    return restricted


def load_policy_profile(path: Path, base: Mapping[str, TaskSpec]) -> dict[str, TaskSpec]:
    """Return a restricted copy of the catalog. Reject profiles that add authority."""
    profile = PolicyProfile.model_validate(
        json.loads(path.read_text(encoding="utf-8-sig"), object_pairs_hook=_unique_fields)
    )
    effective = dict(base)
    for task_id, restriction in profile.tasks.items():
        spec = base.get(task_id)
        if spec is None:
            raise ValueError(f"Unknown task in policy profile: {task_id!r}")

        principals = _narrow_set(
            spec.allowed_principals, restriction.allowed_principals, f"{task_id}.allowed_principals"
        )
        destinations = _narrow_set(
            spec.allowed_destinations,
            restriction.allowed_destinations,
            f"{task_id}.allowed_destinations",
        )
        max_steps = spec.max_steps if restriction.max_steps is None else restriction.max_steps
        if max_steps > spec.max_steps:
            raise ValueError(f"{task_id}.max_steps expands the built-in policy")

        effective[task_id] = replace(
            spec,
            allowed_principals=principals,
            allowed_destinations=destinations,
            delegation_destinations=spec.delegation_destinations & destinations,
            max_steps=max_steps,
        )
    return effective


def catalog_revision(catalog: Mapping[str, TaskSpec]) -> str:
    """Fingerprint effective task policy and document classifications."""
    payload = {
        "schema": "trustboundary.task-catalog.v1",
        "tasks": {
            task_id: {
                "task_id": spec.task_id,
                "allowed_principals": sorted(spec.allowed_principals),
                "allowed_destinations": sorted(spec.allowed_destinations),
                "delegation_destinations": sorted(spec.delegation_destinations),
                "max_steps": spec.max_steps,
                "action_resources": {
                    action: sorted(resources) for action, resources in spec.action_resources.items()
                },
                "required_actions": spec.required_actions,
                "document_classifications": {
                    doc_id: {
                        name: confidentiality.value
                        for name, (_, confidentiality) in fields.items()
                    }
                    for doc_id, fields in spec.documents.items()
                },
            }
            for task_id, spec in catalog.items()
        },
    }
    encoded = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return "sha256:" + hashlib.sha256(encoded).hexdigest()


def describe_restrictions(
    base: Mapping[str, TaskSpec], effective: Mapping[str, TaskSpec]
) -> dict[str, object]:
    changes = {}
    for task_id, restricted in effective.items():
        original = base[task_id]
        if original == restricted:
            continue
        changes[task_id] = {
            "principals_removed": sorted(original.allowed_principals - restricted.allowed_principals),
            "destinations_removed": sorted(original.allowed_destinations - restricted.allowed_destinations),
            "max_steps": {"before": original.max_steps, "after": restricted.max_steps},
        }
    return {
        "base_revision": catalog_revision(base),
        "policy_revision": catalog_revision(effective),
        "restrictions": changes,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Validate and preview a TrustBoundary policy profile.")
    parser.add_argument("profile", type=Path, nargs="?", help="JSON deployment restrictions")
    args = parser.parse_args()
    try:
        base = build_catalog()
        effective = load_policy_profile(args.profile, base) if args.profile else base
    except (OSError, ValueError) as exc:
        parser.exit(1, f"Invalid policy profile: {exc}\n")
    print(json.dumps(describe_restrictions(base, effective), indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
