"""Execution tokens.

An ALLOW for a tool call comes with an ExecutionToken. The executor refuses to
run anything without one. A token is:

  * HMAC-signed, so it cannot be forged or edited,
  * bound to action_id, action digest, session_id and state_version,
  * short lived (expires_at),
  * single use (the executor spends token_id in the ledger).

The signature only proves "the engine issued this". The executor ALSO checks
binding, expiry, state, replay and re-checks hard preconditions itself, so a
valid signature alone is never enough (see tools/executor.py).

Limit: the signing key lives in process memory. Code running in the same
process that can reach the TokenAuthority object could mint tokens. The agent
is never given that object. Real isolation needs a separate process or KMS.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import secrets
from dataclasses import dataclass, field
from typing import Optional

DEFAULT_TOKEN_TTL = 5.0


@dataclass(frozen=True)
class ExecutionToken:
    token_id: str
    action_id: str
    action_digest: str
    session_id: str
    state_version: int
    issued_at: float
    expires_at: float
    signature: str = field(repr=False)


class TokenAuthority:
    def __init__(self, key: Optional[bytes] = None) -> None:
        if key is not None and (not isinstance(key, bytes) or len(key) < 32):
            raise ValueError("key must be at least 32 bytes")
        self.__key = key if key is not None else secrets.token_bytes(32)

    def __repr__(self) -> str:  # never reveal key material
        return "TokenAuthority(<key hidden>)"

    def _sign(self, t_id, a_id, digest, s_id, version, issued, expires) -> str:
        payload = json.dumps(
            [t_id, a_id, digest, s_id, version, issued, expires], separators=(",", ":")
        ).encode("utf-8")
        return hmac.new(self.__key, payload, hashlib.sha256).hexdigest()

    def issue(
        self,
        *,
        action_id: str,
        action_digest: str,
        session_id: str,
        state_version: int,
        now: float,
        ttl: float = DEFAULT_TOKEN_TTL,
    ) -> ExecutionToken:
        token_id = secrets.token_hex(16)
        expires = now + ttl
        sig = self._sign(token_id, action_id, action_digest, session_id, state_version, now, expires)
        return ExecutionToken(token_id, action_id, action_digest, session_id, state_version, now, expires, sig)

    def verify_signature(self, token: object) -> bool:
        """True only for an untampered token issued by this authority."""
        if not isinstance(token, ExecutionToken):
            return False
        try:
            expected = self._sign(
                token.token_id, token.action_id, token.action_digest, token.session_id,
                token.state_version, token.issued_at, token.expires_at,
            )
            return isinstance(token.signature, str) and hmac.compare_digest(expected, token.signature)
        except Exception:
            return False
