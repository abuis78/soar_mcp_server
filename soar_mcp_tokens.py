"""
SOAR MCP Server - Scoped MCP Token Store

Provides per-user, revocable, optionally tool-scoped MCP tokens so that
multiple Cursor / Claude / other MCP clients can share a single SOAR MCP
endpoint without each one carrying a full-access SOAR ph-auth-token.

Each operation opens its own SQLite connection in local/mcp_tokens.sqlite3.
Workers on a single host share revocations, usage and scoped rate limits.
Raw MCP tokens are returned once and verified against salted hashes.
Bound SOAR credentials use Fernet, with an optional external key.

Copyright 2026 Andreas Buis. Licensed for use with the SOAR MCP Server app.
"""

from __future__ import annotations

import base64
import contextlib
import hashlib
import hmac
import json
import logging
import os
import secrets
import sqlite3
import stat
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Optional, Sequence

from soar_mcp_utils import redact_nested

logger = logging.getLogger(__name__)

_TOKEN_PREFIX = "soarmcp_"
_TOKEN_RAW_BYTES = 32  # 256 bits of entropy
_SCHEMA_VERSION = 1
_BUSY_TIMEOUT = 5.0

# Kind of principal a scoped token represents (SPEC-MCP, MCP-G01). Entries
# minted before this field existed carry no value and are read as "mensch".
# "agent" tokens must also carry an agent_id. Enforcement (read gate, policy
# initiator, audit) lives in the handler / policy adapter, not here.
PRINCIPAL_HUMAN = "mensch"
PRINCIPAL_AGENT = "agent"
PRINCIPAL_BROKER = "broker"
PRINCIPAL_TYPES: frozenset[str] = frozenset({PRINCIPAL_HUMAN, PRINCIPAL_AGENT, PRINCIPAL_BROKER})


def broker_allowed_tools(allowed_tools: Optional[Sequence[str]]) -> list[str]:
    """SPEC-MCP MCP-L03/L05 (Phase 4.1): a broker token names the read tools it
    actually needs. Anything outside READ_ONLY_TOOLS is dropped (write and gate
    tools can never be granted to a broker); an empty result is an error.
    Returns the kept list in the given order, without duplicates."""
    from soar_mcp_config import READ_ONLY_TOOLS  # lazy: keep this module importable standalone

    kept: list[str] = []
    for name in list(allowed_tools or []):
        name = str(name).strip()
        if name in READ_ONLY_TOOLS and name not in kept:
            kept.append(name)
    if not kept:
        raise ValueError("a broker token needs allowed_tools naming at least one read-only tool "
                         "(write and approval tools are never granted to brokers)")
    return kept


def normalise_principal(principal_type: object, agent_id: object = None) -> tuple[str, Optional[str]]:
    """Validate (principal_type, agent_id) and return the canonical pair.

    principal_type None/"" -> "mensch" (backwards compatible). Unknown values
    raise ValueError (never silently downgraded). agent_id is required for
    "agent" and dropped (None) for every other type.
    """
    ptype = (str(principal_type).strip().lower() if principal_type else PRINCIPAL_HUMAN)
    if ptype not in PRINCIPAL_TYPES:
        raise ValueError(
            f"principal_type must be one of {sorted(PRINCIPAL_TYPES)}, got {ptype!r}")
    aid = str(agent_id).strip()[:128] if agent_id is not None and str(agent_id).strip() else None
    if ptype == PRINCIPAL_AGENT and not aid:
        raise ValueError("agent_id is required when principal_type is 'agent'")
    if ptype != PRINCIPAL_AGENT:
        aid = None
    return ptype, aid

# Optional out-of-band Fernet key (issue #56). If this environment variable is
# set, it is used for encrypt/decrypt in preference to the key stored in
# the database, so the key can live outside the data file (file-read access
# then no longer equals plaintext access). Must be stable across the token
# lifetime; if set after tokens were minted with a file key, decryption fails.
_FERNET_KEY_ENV = "SOAR_MCP_FERNET_KEY"


def _effective_key(file_key: str) -> str:
    """Return the env-var Fernet key if configured, else the file-stored key."""
    return os.environ.get(_FERNET_KEY_ENV) or file_key


# ── Encryption helpers (Fernet) ────────────────────────────────────────────────

def _have_fernet() -> bool:
    try:
        from cryptography.fernet import Fernet  # noqa: F401
        return True
    except Exception:
        return False


def _new_fernet_key() -> str:
    from cryptography.fernet import Fernet
    return Fernet.generate_key().decode("ascii")


def _encrypt(plaintext: str, fernet_key: str) -> str:
    from cryptography.fernet import Fernet
    return Fernet(fernet_key.encode()).encrypt(plaintext.encode()).decode("ascii")


def _decrypt(ciphertext: str, fernet_key: str) -> str:
    from cryptography.fernet import Fernet
    return Fernet(fernet_key.encode()).decrypt(ciphertext.encode()).decode("utf-8")


# ── Hashing & comparison ───────────────────────────────────────────────────────

def _hash_token(raw_token: str, salt_hex: str) -> str:
    salt = bytes.fromhex(salt_hex)
    return hashlib.sha256(raw_token.encode("utf-8") + salt).hexdigest()


def _const_time_eq(a: str, b: str) -> bool:
    return hmac.compare_digest(a.encode("utf-8"), b.encode("utf-8"))


def sanitise_args_for_audit(args: dict) -> dict:
    """Return a copy of args safe for audit logging: sensitive values redacted, strings truncated."""
    try:
        return redact_nested(args)
    except Exception:
        return {"_redaction_error": "sanitisation failed"}


# ── Legacy SOAR token rate limiter (in-process) ──────────────────────────────

class _RateLimiter:
    def __init__(self) -> None:
        self._buckets: dict[str, list[float]] = {}
        self._lock = threading.Lock()

    def check(self, token_id: str, limit_per_minute: int) -> bool:
        if limit_per_minute <= 0:
            return True
        now = time.time()
        cutoff = now - 60.0
        with self._lock:
            bucket = [t for t in self._buckets.get(token_id, []) if t > cutoff]
            if len(bucket) >= limit_per_minute:
                self._buckets[token_id] = bucket
                return False
            bucket.append(now)
            self._buckets[token_id] = bucket
            return True


# ── Public dataclasses ────────────────────────────────────────────────────────

@dataclass
class MintedToken:
    """Returned ONLY at mint time. The raw token is never persisted."""
    id: str
    label: str
    raw_token: str
    expires_at: Optional[int]
    allowed_tools: Optional[list[str]]
    soar_user_id: str
    principal_type: str = PRINCIPAL_HUMAN
    agent_id: Optional[str] = None


@dataclass
class TokenVerification:
    """Result of TokenStore.verify()."""
    valid: bool
    token_id: Optional[str] = None
    label: Optional[str] = None
    soar_user_id: Optional[str] = None
    soar_call_token: Optional[str] = None
    allowed_tools: Optional[list[str]] = None
    reason: str = ""
    principal_type: str = PRINCIPAL_HUMAN
    agent_id: Optional[str] = None


@dataclass(frozen=True)
class Principal:
    """Who is calling a tool, as the policy adapter needs it (SPEC-MCP
    MCP-W04 / AN-08): principal type, token identity and agent id. Never the
    token value.

    A legacy full ``ph-auth-token`` (no scoped token) is a human without an
    identity (concept decision OQ-7): ``principal_type = mensch``,
    ``legacy = True``, no token_id / soar_user_id. It can read, it executes
    writes only on ALLOW and it can never approve (today's behaviour).
    """
    principal_type: str = PRINCIPAL_HUMAN
    token_id: Optional[str] = None
    soar_user_id: Optional[str] = None
    agent_id: Optional[str] = None
    label: Optional[str] = None
    legacy: bool = False
    allowed_tools: Optional[frozenset[str]] = None

    @classmethod
    def from_verification(cls, tv: Optional["TokenVerification"]) -> "Principal":
        if tv is None:
            return cls(legacy=True)
        return cls(
            principal_type=(getattr(tv, "principal_type", None) or PRINCIPAL_HUMAN),
            token_id=getattr(tv, "token_id", None),
            soar_user_id=getattr(tv, "soar_user_id", None),
            agent_id=getattr(tv, "agent_id", None) if getattr(tv, "principal_type", None) == PRINCIPAL_AGENT else None,
            label=getattr(tv, "label", None),
            legacy=False,
            allowed_tools=frozenset(tv.allowed_tools) if tv.allowed_tools is not None else None,
        )

    @property
    def is_agent(self) -> bool:
        return self.principal_type == PRINCIPAL_AGENT

    @property
    def is_broker(self) -> bool:
        return self.principal_type == PRINCIPAL_BROKER

    @property
    def actor_id(self) -> Optional[str]:
        """Accountable approver identity for the in-app policy layer (#138)."""
        return self.soar_user_id

    def audit_fields(self) -> str:
        """Compact identity for audit lines; never the token value."""
        return (f"principal={'legacy' if self.legacy else self.principal_type} "
                f"token_id={self.token_id or 'legacy'} agent_id={self.agent_id or '-'}")


@dataclass
class TokenSummary:
    """Safe-to-list token metadata (never includes raw or hashed token)."""
    id: str
    label: str
    soar_user_id: str
    allowed_tools: Optional[list[str]]
    created_at: int
    expires_at: Optional[int]
    last_used_at: Optional[int]
    revoked_at: Optional[int]
    principal_type: str = PRINCIPAL_HUMAN
    agent_id: Optional[str] = None

    @property
    def is_active(self) -> bool:
        if self.revoked_at is not None:
            return False
        if self.expires_at is not None and self.expires_at <= int(time.time()):
            return False
        return True


# ── Token store ───────────────────────────────────────────────────────────────

_INSERT_TOKEN = """
    INSERT INTO tokens (id, label, soar_user_id, hash, salt, encrypted_soar_token,
                        allowed_tools, principal_type, agent_id, created_at, expires_at,
                        last_used_at, revoked_at, lookup)
    VALUES (:id, :label, :soar_user_id, :hash, :salt, :encrypted_soar_token,
            :allowed_tools, :principal_type, :agent_id, :created_at, :expires_at,
            :last_used_at, :revoked_at, :lookup)
"""


def _encode_tools(tools: Optional[list[str]]) -> Optional[str]:
    if tools is None:
        return None
    if not isinstance(tools, list) or not all(isinstance(t, str) and t for t in tools):
        raise ValueError("Invalid scoped tool list")
    return json.dumps(tools)


def _create_schema(db: sqlite3.Connection) -> None:
    # Individual statements keep schema creation and legacy import in one transaction.
    db.execute("""CREATE TABLE metadata (
        id INTEGER PRIMARY KEY CHECK (id = 1),
        fernet_key TEXT NOT NULL, lookup_salt TEXT NOT NULL, legacy_digest TEXT
    )""")
    db.execute("""CREATE TABLE tokens (
        id TEXT PRIMARY KEY NOT NULL, label TEXT NOT NULL, soar_user_id TEXT NOT NULL,
        hash TEXT NOT NULL, salt TEXT NOT NULL, encrypted_soar_token TEXT NOT NULL,
        allowed_tools TEXT, principal_type TEXT NOT NULL
            CHECK (principal_type IN ('mensch', 'agent', 'broker')),
        agent_id TEXT, created_at INTEGER NOT NULL, expires_at INTEGER,
        last_used_at INTEGER, revoked_at INTEGER, lookup TEXT UNIQUE,
        CHECK (principal_type != 'agent' OR (agent_id IS NOT NULL AND length(agent_id) > 0))
    )""")
    db.execute("""CREATE TABLE requests (
        token_id TEXT NOT NULL REFERENCES tokens(id) ON DELETE CASCADE,
        used_at REAL NOT NULL
    )""")
    db.execute("CREATE INDEX requests_window ON requests(token_id, used_at)")


def _import_legacy(db: sqlite3.Connection, data: bytes) -> str:
    """Import v1 only. Reject the whole store if even one credential is malformed."""
    try:
        raw = json.loads(data)
        if type(raw["version"]) is not int or raw["version"] != 1 or not isinstance(raw["tokens"], list):
            raise ValueError
        key = raw["fernet_key"]
        if not isinstance(key, str) or not key:
            raise ValueError
        # The old Base64-only fallback generated an unpadded 32-byte key.
        if len(key) == 43:
            key += "="
        effective = _effective_key(key)
        for entry in raw["tokens"]:
            for name in ("id", "label", "soar_user_id", "hash", "salt", "encrypted_soar_token"):
                if not isinstance(entry[name], str) or not entry[name].strip():
                    raise ValueError
            if len(bytes.fromhex(entry["hash"])) != 32 or len(bytes.fromhex(entry["salt"])) != 16:
                raise ValueError
            if entry.get("agent_id") is not None and not isinstance(entry["agent_id"], str):
                raise ValueError
            for name in ("created_at", "expires_at", "last_used_at", "revoked_at"):
                if entry.get(name) is not None and type(entry[name]) is not int:
                    raise ValueError
            encrypted = entry["encrypted_soar_token"]
            if encrypted.startswith("b64:"):
                # Old deployments without cryptography only wrapped the credential.
                plaintext = base64.b64decode(encrypted[4:], altchars=b"-_", validate=True).decode()
                encrypted = _encrypt(plaintext, effective)
            if not _decrypt(encrypted, effective):
                raise ValueError
            db.execute(_INSERT_TOKEN, {
                "id": entry["id"], "label": entry["label"], "soar_user_id": entry["soar_user_id"],
                "hash": entry["hash"], "salt": entry["salt"], "encrypted_soar_token": encrypted,
                "allowed_tools": _encode_tools(entry["allowed_tools"]),
                "principal_type": entry.get("principal_type", PRINCIPAL_HUMAN),
                "agent_id": entry.get("agent_id"), "created_at": entry["created_at"],
                "expires_at": entry["expires_at"], "last_used_at": entry.get("last_used_at"),
                "revoked_at": entry["revoked_at"], "lookup": None,
            })
        return "" if os.environ.get(_FERNET_KEY_ENV) else key
    except Exception:
        # Never include a JSON value, ciphertext or key in an action error.
        raise RuntimeError("Cannot migrate MCP tokens. Check the v1 JSON store and Fernet key.") from None


class TokenStore:
    """Scoped credentials shared by workers using one local SQLite database."""

    _instance_lock = threading.Lock()
    _instances: dict[str, "TokenStore"] = {}

    def __init__(self, store_path: Path):
        # Older callers may still supply the JSON path. Never open it as SQLite.
        self._path = store_path.with_suffix(".sqlite3") if store_path.suffix == ".json" else store_path
        self._legacy = self._path.with_suffix(".json")
        self._archive = self._path.with_suffix(".json.migrated")

    @classmethod
    def default(cls) -> "TokenStore":
        return cls.for_path(Path(__file__).parent / "local" / "mcp_tokens.sqlite3")

    @classmethod
    def for_path(cls, path: Path) -> "TokenStore":
        key = str(path.absolute())
        with cls._instance_lock:
            if key not in cls._instances:
                cls._instances[key] = cls(path.absolute())
            return cls._instances[key]

    def _prepare_file(self) -> None:
        try:
            mode = self._path.lstat().st_mode
        except FileNotFoundError:
            self._path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            try:
                fd = os.open(self._path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
            except FileExistsError:
                mode = self._path.lstat().st_mode
            else:
                os.close(fd)
                return
        if not stat.S_ISREG(mode):
            raise RuntimeError("Expected a regular MCP database file")
        if stat.S_IMODE(mode) != 0o600:
            self._path.chmod(0o600)

    def _initialize(self, db: sqlite3.Connection) -> None:
        if self._archive.exists() or db.execute("SELECT 1 FROM sqlite_master LIMIT 1").fetchone():
            raise RuntimeError("Refusing to initialize an inconsistent MCP token database")
        _create_schema(db)
        digest = None
        if self._legacy.exists():
            if not stat.S_ISREG(self._legacy.lstat().st_mode):
                raise RuntimeError("Expected a regular MCP legacy store file")
            self._legacy.chmod(0o600)
            data = self._legacy.read_bytes()
            file_key = _import_legacy(db, data)
            digest = hashlib.sha256(data).hexdigest()
        else:
            file_key = "" if os.environ.get(_FERNET_KEY_ENV) else _new_fernet_key()
        db.execute("INSERT INTO metadata VALUES (1, ?, ?, ?)",
                   (file_key, secrets.token_hex(16), digest))
        db.execute(f"PRAGMA user_version = {_SCHEMA_VERSION}")

    @contextlib.contextmanager
    def _transaction(self):
        self._prepare_file()
        with contextlib.closing(sqlite3.connect(self._path, timeout=_BUSY_TIMEOUT,
                                               isolation_level=None)) as db, db:
            db.row_factory = sqlite3.Row
            db.execute("PRAGMA foreign_keys = ON")
            db.execute("BEGIN IMMEDIATE")
            version = db.execute("PRAGMA user_version").fetchone()[0]
            if version == 0:
                self._initialize(db)
                # Commit before archiving. A crash here leaves an authoritative DB
                # and a pending rename that the next worker can finish safely.
                db.commit()
                db.execute("BEGIN IMMEDIATE")
            elif version != _SCHEMA_VERSION:
                raise RuntimeError("Unsupported MCP token database version")
            meta = db.execute("SELECT * FROM metadata WHERE id = 1").fetchone()
            if meta is None:
                raise RuntimeError("Missing MCP token database metadata")
            if self._legacy.exists():
                if (self._archive.exists() or not meta["legacy_digest"]
                        or hashlib.sha256(self._legacy.read_bytes()).hexdigest() != meta["legacy_digest"]):
                    raise RuntimeError("Conflicting legacy MCP token store. Stop old workers before migrating.")
                self._legacy.rename(self._archive)
            if meta["legacy_digest"]:
                db.execute("UPDATE metadata SET legacy_digest = NULL WHERE id = 1")
            yield db, meta

    # ── Mint ──────────────────────────────────────────────────────────────────
    def mint(
        self,
        *,
        label: str,
        soar_user_id: str,
        soar_call_token: str,
        allowed_tools: Optional[Sequence[str]] = None,
        lifetime_days: Optional[int] = 90,
        principal_type: Optional[str] = None,
        agent_id: Optional[str] = None,
    ) -> MintedToken:
        """Mint a new scoped MCP token.

        Args:
            label: human-readable label (e.g. 'alice@cursor-laptop').
            soar_user_id: SOAR user this token acts on behalf of.
            soar_call_token: the ph-auth-token used downstream when calling
                SOAR APIs. Stored encrypted; never returned.
            allowed_tools: list of tool names this token may invoke,
                or None for all (subject to asset config).
            lifetime_days: token validity; None = never expires.
            principal_type: "mensch" (default), "agent" or "broker" (MCP-G01).
            agent_id: identifier of the agent; required for "agent", ignored
                otherwise.

        Returns:
            MintedToken with raw_token (show once to user, never again).
        """
        if not (label and label.strip() and soar_user_id and soar_user_id.strip() and soar_call_token):
            raise ValueError("label, soar_user_id and soar_call_token are all required")
        ptype, aid = normalise_principal(principal_type, agent_id)

        raw = _TOKEN_PREFIX + secrets.token_urlsafe(_TOKEN_RAW_BYTES)
        salt_hex = secrets.token_hex(16)
        token_id = "tok_" + secrets.token_urlsafe(8)
        now = int(time.time())
        expires_at: Optional[int]
        expires_at = now + int(lifetime_days) * 86400 if lifetime_days else None
        allowed_tools_list = list(allowed_tools) if allowed_tools else None
        if ptype == PRINCIPAL_BROKER:
            allowed_tools_list = broker_allowed_tools(allowed_tools)

        with self._transaction() as (db, meta):
            db.execute(_INSERT_TOKEN, {
                "lookup": _hash_token(raw, meta["lookup_salt"]),
                "id": token_id,
                "label": label.strip()[:128],
                "soar_user_id": soar_user_id.strip()[:128],
                "hash": _hash_token(raw, salt_hex),
                "salt": salt_hex,
                "encrypted_soar_token": _encrypt(soar_call_token, _effective_key(meta["fernet_key"])),
                "allowed_tools": _encode_tools(allowed_tools_list),
                "principal_type": ptype,
                "agent_id": aid,
                "created_at": now,
                "expires_at": expires_at,
                "last_used_at": None,
                "revoked_at": None,
            })

        logger.info("[MCP tokens] minted token id=%s label=%s expires=%s principal=%s",
                    token_id, label, expires_at, ptype)
        return MintedToken(
            id=token_id,
            label=label,
            raw_token=raw,
            expires_at=expires_at,
            allowed_tools=allowed_tools_list,
            soar_user_id=soar_user_id,
            principal_type=ptype,
            agent_id=aid,
        )

    # ── Verify ───────────────────────────────────────────────────────────────
    def verify(self, presented: str, *, rate_limit: int = 120) -> Optional[TokenVerification]:
        """Verify a presented token.

        Returns None if the token doesn't look like one we issued
        (so the caller can fall through to legacy auth). Returns a
        TokenVerification(valid=False, reason=...) if it does look like
        ours but is expired/revoked/rate-limited.
        """
        if not presented or not presented.startswith(_TOKEN_PREFIX):
            return None

        with self._transaction() as (db, meta):
            # The DB-wide salted index avoids scanning every token. Legacy hashes
            # only have per-token salts, so index them on first successful use.
            lookup = _hash_token(presented, meta["lookup_salt"])
            row = db.execute("SELECT * FROM tokens WHERE lookup = ?", (lookup,)).fetchone()
            if row is None:
                for candidate in db.execute("SELECT * FROM tokens WHERE lookup IS NULL"):
                    if _const_time_eq(_hash_token(presented, candidate["salt"]), candidate["hash"]):
                        row = candidate
                        break
            if row is None or not _const_time_eq(_hash_token(presented, row["salt"]), row["hash"]):
                return TokenVerification(valid=False, reason="unknown_token")

            now = time.time()
            token_id = row["id"]

            def reject(reason: str) -> TokenVerification:
                return TokenVerification(valid=False, token_id=token_id, label=row["label"], reason=reason)

            if row["revoked_at"] is not None:
                return reject("revoked")
            if row["expires_at"] is not None and row["expires_at"] <= now:
                return reject("expired")
            if rate_limit > 0:
                db.execute("DELETE FROM requests WHERE token_id = ? AND used_at <= ?", (token_id, now - 60))
                count = db.execute("SELECT count(*) FROM requests WHERE token_id = ?", (token_id,)).fetchone()[0]
                if count >= rate_limit:
                    return reject("rate_limited")
            try:
                call_token = _decrypt(row["encrypted_soar_token"], _effective_key(meta["fernet_key"]))
                if not call_token:
                    return reject("decrypt_failure")
            except Exception:
                logger.error("[MCP tokens] Failed to decrypt bound SOAR credential")
                return reject("decrypt_failure")

            if rate_limit > 0:
                db.execute("INSERT INTO requests VALUES (?, ?)", (token_id, now))
            if row["lookup"] is None:
                db.execute("UPDATE tokens SET lookup = ? WHERE id = ?", (lookup, token_id))
            db.execute("UPDATE tokens SET last_used_at = ? WHERE id = ?", (int(now), token_id))
            return TokenVerification(
                valid=True, token_id=token_id, label=row["label"], soar_user_id=row["soar_user_id"],
                soar_call_token=call_token, principal_type=row["principal_type"], agent_id=row["agent_id"],
                allowed_tools=json.loads(row["allowed_tools"]) if row["allowed_tools"] is not None else None,
            )

    def list(self, *, include_revoked: bool = False) -> list[TokenSummary]:
        with self._transaction() as (db, _):
            rows = db.execute("""SELECT id, label, soar_user_id, allowed_tools, created_at, expires_at,
                                        last_used_at, revoked_at, principal_type, agent_id
                                 FROM tokens WHERE ? OR revoked_at IS NULL ORDER BY rowid""", (include_revoked,))
            summaries = []
            for row in rows:
                fields = dict(row)
                if fields["allowed_tools"] is not None:
                    fields["allowed_tools"] = json.loads(fields["allowed_tools"])
                summaries.append(TokenSummary(**fields))
            return summaries

    def revoke(self, token_id: str) -> bool:
        with self._transaction() as (db, _):
            updated = db.execute("UPDATE tokens SET revoked_at = ? WHERE id = ? AND revoked_at IS NULL",
                                 (int(time.time()), token_id)).rowcount
        if updated:
            logger.info("[MCP tokens] revoked token id=%s", token_id)
        return bool(updated)

    def purge_expired(self, *, older_than_days: int = 90) -> int:
        """Remove tokens that have been expired or revoked for longer than the retention period."""
        now = int(time.time())
        cutoff = now - older_than_days * 86400
        with self._transaction() as (db, _):
            db.execute("DELETE FROM requests WHERE used_at <= ?", (now - 60,))
            return db.execute("DELETE FROM tokens WHERE revoked_at < ? OR expires_at < ?",
                              (cutoff, cutoff)).rowcount
