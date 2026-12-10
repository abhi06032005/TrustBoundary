"""Opaque-token authentication for the isolated local research runtime."""

from __future__ import annotations

import hashlib
import hmac
import json
from dataclasses import dataclass
from typing import Mapping


@dataclass(frozen=True, slots=True)
class AuthenticatedPrincipal:
    principal_id: str


class AuthenticationError(Exception):
    pass


class TokenAuthenticator:
    """Maps high-entropy bearer tokens to principals without request-supplied roles."""

    def __init__(self, token_to_principal: Mapping[str, str]):
        self._entries = tuple(
            (hashlib.sha256(token.encode("utf-8")).digest(), principal)
            for token, principal in token_to_principal.items()
            if token and principal
        )

    @classmethod
    def from_json(cls, value: str | None) -> "TokenAuthenticator":
        if not value:
            return cls({})
        parsed = json.loads(value)
        if not isinstance(parsed, dict) or not all(
            isinstance(k, str) and isinstance(v, str) for k, v in parsed.items()
        ):
            raise ValueError("TB2_PRINCIPAL_TOKENS must be a JSON object of token to principal")
        return cls(parsed)

    @property
    def configured(self) -> bool:
        return bool(self._entries)

    def authenticate(self, token: str | None) -> AuthenticatedPrincipal:
        if not token:
            raise AuthenticationError("Bearer token required")
        candidate = hashlib.sha256(token.encode("utf-8")).digest()
        matched_principal: str | None = None
        # Compare all fixed-length digests so lookup time does not reveal which
        # configured token prefix or position matched.
        for expected, principal in self._entries:
            if hmac.compare_digest(candidate, expected):
                matched_principal = principal
        if matched_principal is None:
            raise AuthenticationError("Invalid bearer token")
        return AuthenticatedPrincipal(matched_principal)

