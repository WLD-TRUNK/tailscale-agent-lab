"""Reference core for a Zero-Exposure 1Password Relay API serving an AI agent.

Design contract:
- Secret generation happens exclusively inside the relay using CSPRNG (`secrets`).
- Writing to the AI-dedicated vault is delegated to a `VaultStore` backend
  (wire a 1Password SDK / CLI adapter on the relay host; never hand the Service
  Account token to the agent or worker VM).
- Responses return only metadata (`item`, `item_id`, `version`); plaintext secrets
  never enter responses, exceptions, or agent logs, and `read` is rejected.
- `create` and `rotate` permissions are separated (`allow_rotate=False` by default).
"""
from dataclasses import dataclass, field
import secrets
from typing import Protocol

TRUSTED_CALLERS = frozenset({"tag:muse"})
ALLOWED_ITEMS = frozenset({"staging-login", "sandbox-api"})
FORBIDDEN_FIELDS = frozenset({"caller", "client", "password", "secret", "token", "value"})


class Rejected(ValueError):
    """Raised when an agent request violates the zero-exposure relay contract."""


class VaultStore(Protocol):
    """Backend boundary encapsulating an AI-dedicated 1Password vault."""

    def exists(self, item: str) -> bool: ...
    def put_secret(self, item: str, secret_value: str) -> tuple[str, int]: ...


@dataclass
class InMemoryVaultStore:
    """In-memory VaultStore implementation used for offline unit tests."""

    _records: dict[str, tuple[str, int, str]] = field(
        default_factory=dict, init=False, repr=False
    )

    def exists(self, item: str) -> bool:
        return item in self._records

    def put_secret(self, item: str, secret_value: str) -> tuple[str, int]:
        if item in self._records:
            item_id, prev_ver, _ = self._records[item]
            version = prev_ver + 1
        else:
            item_id = f"op_ai_{item.replace('-', '_')}"
            version = 1
        self._records[item] = (item_id, version, secret_value)
        return item_id, version


def _valid_request_id(value: str) -> bool:
    return (
        1 <= len(value) <= 32
        and value.isascii()
        and all(ch.isalnum() or ch in "-_" for ch in value)
    )


@dataclass
class ZeroExposureRelay:
    """Application-layer policy gate placed in front of an AI-dedicated vault.

    `caller` must be extracted from verified transport identity (e.g., Tailscale
    WhoIs peer tag on a tailnet-only HTTPS listener), never from request JSON.
    """

    store: VaultStore = field(default_factory=InMemoryVaultStore)
    allow_rotate: bool = False
    allowed_items: frozenset[str] = ALLOWED_ITEMS
    trusted_callers: frozenset[str] = TRUSTED_CALLERS
    _idempotency: dict[str, tuple[tuple[str, str, str], dict]] = field(
        default_factory=dict, init=False, repr=False
    )

    def handle(self, caller: str, payload: dict) -> dict:
        if type(caller) is not str or caller not in self.trusted_callers:
            raise Rejected("untrusted caller identity")
        if type(payload) is not dict or any(
            type(k) is not str or type(v) is not str for k, v in payload.items()
        ):
            raise Rejected("payload must be a flat string dictionary")
        if set(payload) & FORBIDDEN_FIELDS:
            raise Rejected("secret values and caller identity cannot be supplied by client")

        action = payload.get("action")
        item = payload.get("item")
        if item not in self.allowed_items:
            raise Rejected("item is outside the AI-dedicated vault allowlist")

        if action == "read":
            raise Rejected("read is disabled: secret values never leave the relay")

        if action == "exists":
            if set(payload) != {"action", "item"}:
                raise Rejected("unexpected fields for exists check")
            return {"item": item, "exists": self.store.exists(item)}

        if action not in ("create", "rotate") or set(payload) != {
            "action",
            "item",
            "request_id",
        }:
            raise Rejected("unsupported action or malformed fields")

        rid = payload["request_id"]
        if not _valid_request_id(rid):
            raise Rejected("invalid request_id format")

        signature = (caller, action, item)
        if rid in self._idempotency:
            prev_sig, prev_receipt = self._idempotency[rid]
            if prev_sig != signature:
                raise Rejected("request_id cannot be reused for a different operation")
            return dict(prev_receipt)

        if action == "rotate" and not self.allow_rotate:
            raise Rejected("rotate is disabled by create-only policy")

        already_exists = self.store.exists(item)
        if action == "create" and already_exists:
            raise Rejected("item already exists; rotate permission is separate")
        if action == "rotate" and not already_exists:
            raise Rejected("cannot rotate an item that does not exist")

        generated_secret = secrets.token_urlsafe(24)
        item_id, version = self.store.put_secret(item, generated_secret)
        receipt = {
            "item": item,
            "item_id": item_id,
            "version": version,
        }
        self._idempotency[rid] = (signature, receipt)
        return dict(receipt)
