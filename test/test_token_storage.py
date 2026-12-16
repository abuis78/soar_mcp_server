"""Storage boundary tests for migrations, transactions and independent workers."""
from __future__ import annotations

import base64
import hashlib
import json
import multiprocessing
import os
import sqlite3
import sys
import tempfile
import unittest
from concurrent.futures import ProcessPoolExecutor
from contextlib import closing
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

from cryptography.fernet import Fernet

from soar_mcp_tokens import TokenStore


def _mint(path, label):
    return TokenStore(path).mint(label=label, soar_user_id="alice", soar_call_token="dummy-credential")


def _verify(path, raw, limit):
    result = TokenStore(path).verify(raw, rate_limit=limit)
    return result.valid, result.reason


def _revoke(path, token_id):
    return TokenStore(path).revoke(token_id)


def _legacy_entry(key, name, **overrides):
    """Reproduce the v1 disk format independently of the new writer."""
    salt = os.urandom(16)
    raw = f"soarmcp_{name}".encode()
    return dict({
        "id": f"tok_{name}", "label": name, "soar_user_id": "alice",
        "hash": hashlib.sha256(raw + salt).hexdigest(), "salt": salt.hex(),
        "encrypted_soar_token": Fernet(key).encrypt(b"dummy-credential").decode(),
        "created_at": 100, "expires_at": None, "last_used_at": 200, "revoked_at": None,
        "allowed_tools": ["get_case"],
    }, **overrides)


class SQLiteTokenStoreTest(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.path = Path(directory.name) / "mcp_tokens.sqlite3"
        self.store = TokenStore(self.path)
        self.legacy = self.path.with_suffix(".json")
        self.archive = self.path.with_suffix(".json.migrated")
        self.key = Fernet.generate_key()
        self.enterContext(patch.dict(os.environ, SOAR_MCP_FERNET_KEY=""))

    def write_legacy(self, entries, key=None):
        self.legacy.write_text(json.dumps({
            "version": 1, "fernet_key": (key or self.key).decode(), "tokens": entries,
        }))

    def test_migrate_once_preserving_principals_scopes_and_revocations(self):
        self.write_legacy([
            _legacy_entry(self.key, "human"),
            _legacy_entry(self.key, "agent", principal_type="agent", agent_id="triage"),
            _legacy_entry(self.key, "broker", principal_type="broker", allowed_tools=[]),
            _legacy_entry(self.key, "expired", expires_at=300),
            _legacy_entry(self.key, "revoked", revoked_at=400),
        ])
        original = self.legacy.read_bytes()
        summaries = TokenStore(self.legacy).list(include_revoked=True)
        self.assertEqual([t.principal_type for t in summaries[:3]], ["mensch", "agent", "broker"])
        self.assertEqual(summaries[0].last_used_at, 200)
        self.assertEqual(summaries[3].expires_at, 300)
        self.assertEqual(summaries[4].revoked_at, 400)
        self.assertFalse(self.legacy.exists())
        self.assertEqual(self.archive.read_bytes(), original)
        self.assertEqual(self.archive.stat().st_mode & 0o777, 0o600)
        human = self.store.verify("soarmcp_human")
        self.assertTrue(human.valid)
        self.assertEqual(human.principal_type, "mensch")
        self.assertEqual(human.soar_call_token, "dummy-credential")
        self.assertEqual(human.allowed_tools, ["get_case"])
        self.assertEqual(self.store.verify("soarmcp_agent").agent_id, "triage")
        self.assertEqual(self.store.verify("soarmcp_broker").allowed_tools, [])
        self.assertEqual(self.store.verify("soarmcp_revoked").reason, "revoked")
        self.assertEqual(self.store.verify("soarmcp_expired").reason, "expired")
        self.assertTrue(self.store.revoke("tok_human"))
        self.assertEqual(TokenStore(self.path).verify("soarmcp_human").reason, "revoked")
        with closing(sqlite3.connect(self.path)) as db:
            self.assertEqual(db.execute("PRAGMA user_version").fetchone()[0], 1)
            self.assertEqual(db.execute("SELECT count(lookup) FROM tokens").fetchone()[0], 3)

    def test_migration_reencrypts_legacy_base64_credential(self):
        old = "b64:" + base64.urlsafe_b64encode(b"old-credential").decode()
        self.write_legacy([_legacy_entry(self.key, "old", encrypted_soar_token=old)],
                          key=self.key.rstrip(b"="))
        self.assertEqual(self.store.verify("soarmcp_old").soar_call_token, "old-credential")
        for value in (old.encode(), b"old-credential"):
            self.assertNotIn(value, self.path.read_bytes())

    def test_migration_failure_rolls_back_and_can_be_retried(self):
        entry = _legacy_entry(self.key, "human")
        for invalid in (entry, dict(entry, id="two", allowed_tools="get_case"),
                        dict(entry, id="two", encrypted_soar_token="secret-invalid-ciphertext"),
                        dict(entry, id="two", principal_type="unknown")):
            with self.subTest(field=invalid["id"]):
                self.write_legacy([entry, invalid])
                with self.assertRaisesRegex(RuntimeError, "Cannot migrate") as error:
                    self.store.verify("soarmcp_human")
                self.assertNotIn("secret-invalid-ciphertext", str(error.exception))
                self.assertTrue(self.legacy.exists())
                self.assertFalse(self.archive.exists())
                with closing(sqlite3.connect(self.path)) as db:
                    self.assertEqual(db.execute("PRAGMA user_version").fetchone()[0], 0)
                    self.assertEqual(db.execute("SELECT count(*) FROM sqlite_master").fetchone()[0], 0)
        self.write_legacy([entry])
        self.assertTrue(self.store.verify("soarmcp_human").valid)

    def test_archive_retry_after_commit_and_no_stale_json_replay(self):
        self.write_legacy([_legacy_entry(self.key, "human")])
        with patch.object(Path, "rename", side_effect=OSError("interrupted")):
            with self.assertRaises(OSError):
                self.store.list()
        self.assertTrue(self.legacy.exists())
        with closing(sqlite3.connect(self.path)) as db:
            self.assertEqual(db.execute("SELECT count(*) FROM tokens").fetchone()[0], 1)
        self.assertTrue(TokenStore(self.path).revoke("tok_human"))
        self.legacy.write_bytes(self.archive.read_bytes())
        with self.assertRaisesRegex(RuntimeError, "Conflicting"):
            self.store.verify("soarmcp_human")
        self.legacy.unlink()
        self.assertEqual(self.store.verify("soarmcp_human").reason, "revoked")
        self.path.unlink()
        with self.assertRaisesRegex(RuntimeError, "inconsistent"):
            self.store.verify("soarmcp_human")

    def test_no_secrets_on_disk_or_in_listing_with_external_key(self):
        os.environ["SOAR_MCP_FERNET_KEY"] = self.key.decode()
        token = _mint(self.path, "private")
        self.assertTrue(self.store.verify(token.raw_token).valid)
        for secret in (token.raw_token.encode(), b"dummy-credential", self.key):
            self.assertNotIn(secret, self.path.read_bytes())
            self.assertNotIn(secret.decode(), repr(self.store.list()))
        os.environ["SOAR_MCP_FERNET_KEY"] = Fernet.generate_key().decode()
        self.assertEqual(self.store.verify(token.raw_token).reason, "decrypt_failure")
        os.environ["SOAR_MCP_FERNET_KEY"] = self.key.decode()
        self.assertTrue(self.store.verify(token.raw_token, rate_limit=2).valid)

    def test_missing_crypto_cannot_downgrade_to_base64(self):
        self.store.list()
        with patch.dict(sys.modules, {"cryptography.fernet": None}):
            with self.assertRaises(ImportError):
                _mint(self.path, "blocked")
        self.assertEqual(self.store.list(), [])

    def test_connectivity_reports_failed_migration_without_disclosing_secrets(self):
        with patch.dict(sys.modules, {
            "phantom": Mock(), "phantom.app": Mock(),
            "phantom.base_connector": SimpleNamespace(BaseConnector=object),
            "phantom.action_result": Mock(),
        }):
            import soar_mcp_connector as connector
        self.legacy.write_text("invalid secret data")
        config = SimpleNamespace(enabled_tools=set(), scoped_tokens_enabled=True)
        asset = connector.SoarMcpConnector()
        asset._asset_name = "test"
        asset.save_progress = Mock()
        asset.debug_print = Mock()
        result = Mock()
        asset.add_action_result = Mock(return_value=result)
        with patch.object(connector, "get_config", return_value=config), \
                patch.object(TokenStore, "default", return_value=self.store):
            asset._handle_test_connectivity({})
        status, message = result.set_status.call_args.args
        self.assertEqual(status, connector.phantom.APP_ERROR)
        self.assertIn("storage check failed", message)
        self.assertNotIn("invalid secret data", str(asset.debug_print.call_args))

    def test_unsupported_schema_and_corruption_fail_closed(self):
        self.store.list()
        with closing(sqlite3.connect(self.path)) as db:
            db.execute("PRAGMA user_version = 999")
        with self.assertRaisesRegex(RuntimeError, "Unsupported"):
            self.store.verify("soarmcp_unknown")
        self.path.write_bytes(b"corrupt database")
        with self.assertRaises(sqlite3.DatabaseError):
            self.store.list()
        self.assertEqual(self.path.read_bytes(), b"corrupt database")
        self.assertIsNone(self.store.verify("legacy"))

    def test_busy_store_never_accepts_or_reports_revocation(self):
        m = _mint(self.path, "user")
        with closing(sqlite3.connect(self.path)) as db, patch("soar_mcp_tokens._BUSY_TIMEOUT", 0.01):
            db.execute("BEGIN IMMEDIATE")
            with self.assertRaises(sqlite3.OperationalError):
                self.store.verify(m.raw_token)
            with self.assertRaises(sqlite3.OperationalError):
                self.store.revoke(m.id)
        self.assertIsNone(self.store.list()[0].last_used_at)
        self.assertTrue(self.store.revoke(m.id))

    def test_usage_write_failure_rolls_back_request_and_timestamp(self):
        m = _mint(self.path, "user")
        with closing(sqlite3.connect(self.path)) as db:
            db.execute("""CREATE TRIGGER fail_usage BEFORE UPDATE OF last_used_at ON tokens
                          BEGIN SELECT RAISE(ABORT, 'write failure'); END""")
            with self.assertRaises(sqlite3.IntegrityError):
                self.store.verify(m.raw_token, rate_limit=1)
            self.assertIsNone(self.store.list()[0].last_used_at)
            self.assertEqual(db.execute("SELECT count(*) FROM requests").fetchone()[0], 0)
            db.execute("DROP TRIGGER fail_usage")
        self.assertTrue(self.store.verify(m.raw_token, rate_limit=1).valid)

    def test_shared_window_expiry_disabled_limit_and_purge(self):
        with patch("soar_mcp_tokens.time.time", return_value=1000):
            m = _mint(self.path, "revoked")
            self.assertTrue(self.store.verify(m.raw_token, rate_limit=1).valid)
            self.assertTrue(self.store.verify(m.raw_token, rate_limit=0).valid)
            self.assertEqual(TokenStore(self.path).verify(m.raw_token, rate_limit=1).reason, "rate_limited")
            self.store.mint(label="expired", soar_user_id="user", soar_call_token="secret", lifetime_days=1)
            self.store.mint(label="active", soar_user_id="user", soar_call_token="secret", lifetime_days=None)
        with patch("soar_mcp_tokens.time.time", return_value=1060):
            self.assertTrue(self.store.verify(m.raw_token, rate_limit=1).valid)
            self.store.revoke(m.id)
            self.assertEqual(self.store.purge_expired(), 0)
        with patch("soar_mcp_tokens.time.time", return_value=1000 + 92 * 86400):
            self.assertEqual(self.store.purge_expired(), 2)
            self.assertEqual([t.label for t in self.store.list(include_revoked=True)], ["active"])
            self.assertEqual(self.store.verify(m.raw_token).reason, "unknown_token")

    def test_processes_migrate_mint_verify_and_revoke_together(self):
        self.write_legacy([_legacy_entry(self.key, "old")])
        with ProcessPoolExecutor(max_workers=4, mp_context=multiprocessing.get_context("spawn")) as pool:
            jobs = [pool.submit(_mint, self.path, f"worker{i}") for i in range(8)]
            checks = [pool.submit(_verify, self.path, "soarmcp_old", 3) for _ in range(10)]
            minted = [job.result(timeout=20) for job in jobs]
            results = [job.result(timeout=20) for job in checks]
            self.assertEqual(results.count((True, "")), 3)
            self.assertEqual(results.count((False, "rate_limited")), 7)
            revokes = [pool.submit(_revoke, self.path, "tok_old") for _ in range(4)]
            verifications = [pool.submit(_verify, self.path, m.raw_token, 0) for m in minted]
            self.assertEqual(sum(job.result(timeout=20) for job in revokes), 1)
            self.assertTrue(all(job.result(timeout=20)[0] for job in verifications))
            self.assertEqual(pool.submit(_verify, self.path, "soarmcp_old", 0).result(timeout=20),
                             (False, "revoked"))
        fresh = TokenStore(self.path)
        self.assertEqual({t.id for t in fresh.list()}, {m.id for m in minted})
        self.assertEqual(fresh.verify("soarmcp_old").reason, "revoked")
        self.assertTrue(all(fresh.verify(m.raw_token).valid for m in minted))
