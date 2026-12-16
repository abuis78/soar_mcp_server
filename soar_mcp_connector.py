#!/usr/bin/env python3
"""
SOAR MCP Server — BaseConnector

This connector handles the standard SOAR app actions (test connectivity,
get config). The actual MCP server functionality is provided by the REST
handler registered as 'rest_handler' in soar_mcp_server.json.

Copyright 2026 Andreas Buis
"""

import json
import os
import sys
import tempfile

import phantom.app as phantom
from phantom.base_connector import BaseConnector
from phantom.action_result import ActionResult

_app_dir = os.path.dirname(os.path.abspath(__file__))
if _app_dir not in sys.path:
    sys.path.insert(0, _app_dir)

from soar_mcp_config import (
    ALL_TOOLS,
    READ_ONLY_TOOLS,
    McpConfigLoader,
    build_posture_report,
    get_config,
)
from soar_mcp_handler import build_mcp_endpoint

try:
    from soar_mcp_tokens import TokenStore, normalise_principal
except Exception:  # noqa: BLE001
    TokenStore = None  # type: ignore[misc,assignment]
    normalise_principal = None  # type: ignore[assignment]


class SoarMcpConnector(BaseConnector):
    """
    Standard SOAR connector for the SOAR MCP Server app.

    This connector provides health-check and configuration-inspection actions.
    The MCP protocol handling is done entirely by SoarMcpRestHandler in
    soar_mcp_handler.py — this connector does NOT handle MCP directly.
    """

    def __init__(self) -> None:
        super().__init__()
        self._base_url: str = ""
        self._auth_token: str = ""

    def initialize(self) -> bool:
        asset_cfg = self.get_config()
        # Asset config field is used for Test Connectivity; fall back to the
        # SOAR system base URL (Administration → Company Settings → Base URL).
        self._base_url = (
            (asset_cfg.get("base_url") or "").strip().rstrip("/")
            or self._get_soar_base_url()
        )
        self._auth_token = (asset_cfg.get("auth_token") or "").strip()
        self._asset_name = self._get_asset_name()
        # Sync asset config checkboxes → local/asset_overrides.json so the
        # REST handler picks up any tool enable/disable changes immediately.
        self._write_asset_overrides(asset_cfg)
        return phantom.APP_SUCCESS

    def _get_soar_base_url(self) -> str:
        """Return the SOAR system base URL from Administration → Company Settings."""
        try:
            import phantom.rest as _pr
            url = _pr.get_phantom_base_url()
            if url:
                return url.strip().rstrip("/")
        except Exception:
            pass
        return ""

    def _get_asset_name(self) -> str:
        """Return the SOAR asset name for this connector instance."""
        # Method 1: SOAR SDK method (newer SDK versions)
        try:
            name = self.get_asset_name()
            if name:
                return str(name)
        except Exception:
            pass

        # Method 2: Internal connector info dict
        try:
            info = getattr(self, "_connector_info", {}) or {}
            name = info.get("asset_name") or info.get("name") or ""
            if name:
                return str(name)
        except Exception:
            pass

        # Method 3: Internal _connector dict (used by some SOAR versions)
        try:
            conn = getattr(self, "_connector", {}) or {}
            name = conn.get("asset_name") or conn.get("name") or ""
            if name:
                return str(name)
        except Exception:
            pass

        # Method 4: Query SOAR REST API via asset_id (most reliable fallback)
        try:
            asset_id = self.get_asset_id()
            if asset_id and self._base_url and self._auth_token:
                import requests as _req
                resp = _req.get(
                    f"{self._base_url}/rest/asset/{asset_id}",
                    headers={"ph-auth-token": self._auth_token},
                    # Respect configured ssl_verify instead of hardcoding False.
                    # Defaults to True (fail-secure) before asset overrides load.
                    verify=get_config().ssl_verify,
                    timeout=10,
                )
                if resp.status_code == 200:
                    data = resp.json()
                    name = data.get("name") or data.get("asset_name") or ""
                    if name:
                        return str(name)
        except Exception:
            pass

        return ""

    def _write_asset_overrides(self, asset_cfg: dict) -> None:
        """
        Read tool checkboxes and AI instructions from the SOAR asset config
        and persist them to local/asset_overrides.json.

        The REST handler calls get_config(reload=True) on each request,
        which reads this file and applies it on top of mcp.conf.

        Logic per tool:
          - asset_cfg has True  → explicitly enabled
          - asset_cfg has False → explicitly disabled
          - asset_cfg is None / key absent → use the built-in default
            (read tools ON, write tools OFF)
        """
        tool_overrides: dict = {}
        for tool in ALL_TOOLS:
            val = asset_cfg.get(f"tool_{tool}")
            if val is True:
                tool_overrides[tool] = True
            elif val is False:
                tool_overrides[tool] = False
            else:
                # Key absent or None → use built-in default
                tool_overrides[tool] = (tool in READ_ONLY_TOOLS)

        ai_instructions = (asset_cfg.get("ai_instructions") or "").strip()

        # enable_test_harness checkbox — None means "not set in asset config,
        # fall back to mcp.conf [safety] value".
        eth_val = asset_cfg.get("enable_test_harness")
        enable_test_harness = bool(eth_val) if eth_val is not None else None

        # policy_enabled checkbox (#144) — None means "not set in asset config,
        # fall back to mcp.conf [policy] value".
        pol_val = asset_cfg.get("policy_enabled")
        policy_enabled = bool(pol_val) if pol_val is not None else None

        # Custom Function draft-write allowlist (#159). Empty string is meaningful
        # ("explicitly no repositories"), so only None falls back to mcp.conf.
        cf_ids_val = asset_cfg.get("custom_function_write_scm_ids")
        cf_write_scm_ids = str(cf_ids_val).strip() if cf_ids_val is not None else None

        # Agent read exceptions (SPEC-MCP MCP-L02). Same semantics: empty string
        # = explicitly none; None = fall back to mcp.conf [policy].
        are_val = asset_cfg.get("agent_read_exceptions")
        agent_read_exceptions = str(are_val).strip() if are_val is not None else None

        # Policy Manager connection (SPEC-MCP MCP-G03). Strings are paths/URLs,
        # never secrets. None = not set in the asset config -> mcp.conf [policy].
        # Empty string is meaningful for policy_mode ("" = today's path).
        policy_conn = {}
        for key in ("policy_mode", "policy_service_url", "policy_client_cert",
                    "policy_client_key", "policy_ca", "approval_playbook"):
            val = asset_cfg.get(key)
            policy_conn[key] = str(val).strip() if val is not None else None
        timeout_val = asset_cfg.get("policy_timeout_s")
        try:
            policy_timeout_s = float(timeout_val) if timeout_val not in (None, "") else None
        except (TypeError, ValueError):
            policy_timeout_s = None

        ssl_val = asset_cfg.get("ssl_verify")
        ssl_verify = bool(ssl_val) if ssl_val is not None else None

        # Build the correct MCP endpoint URL (base_url is from asset config for
        # test connectivity or the system base URL).
        mcp_endpoint = ""
        if self._base_url and self._asset_name:
            mcp_endpoint = build_mcp_endpoint(self._base_url, self._asset_name)

        # Security: the SOAR auth_token is intentionally NOT persisted here.
        # It is resolved per-request by the handler from the incoming header
        # (soar_mcp_handler.py) and must never be written to disk in cleartext
        # or rendered into a widget. Config-builder widgets show a placeholder.
        overrides = {
            "tools": tool_overrides,
            "scoped_tokens_enabled": asset_cfg.get("scoped_tokens_enabled"),
            "scoped_tokens_required": asset_cfg.get("scoped_tokens_required"),
            "ai_instructions": ai_instructions,
            "enable_test_harness": enable_test_harness,
            "policy_enabled": policy_enabled,
            "custom_function_write_scm_ids": cf_write_scm_ids,
            "agent_read_exceptions": agent_read_exceptions,
            "policy_mode": policy_conn["policy_mode"],
            "policy_service_url": policy_conn["policy_service_url"],
            "policy_timeout_s": policy_timeout_s,
            "policy_client_cert": policy_conn["policy_client_cert"],
            "policy_client_key": policy_conn["policy_client_key"],
            "policy_ca": policy_conn["policy_ca"],
            "approval_playbook": policy_conn["approval_playbook"],
            "ssl_verify": ssl_verify,
            "asset_name": self._asset_name,
            "base_url": self._base_url,
            "mcp_endpoint": mcp_endpoint,
        }

        app_dir = os.path.dirname(os.path.abspath(__file__))
        local_dir = os.path.join(app_dir, "local")
        try:
            os.makedirs(local_dir, exist_ok=True)
            overrides_path = os.path.join(local_dir, "asset_overrides.json")
            with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", dir=local_dir, delete=False) as fh:
                json.dump(overrides, fh, indent=2)
            os.replace(fh.name, overrides_path)
            self.debug_print(
                f"[MCP] Asset overrides written: "
                f"{sum(1 for v in tool_overrides.values() if v)} tools enabled"
            )
        except Exception as exc:
            raise RuntimeError("Could not save MCP asset permissions") from exc

        # Invalidate the config cache so this process also sees the new values
        get_config(reload=True)

    def finalize(self) -> bool:
        return phantom.APP_SUCCESS

    def handle_action(self, param: dict) -> bool:
        action_id = self.get_action_identifier()
        dispatch = {
            "test_connectivity": self._handle_test_connectivity,
            "get_mcp_config": self._handle_get_mcp_config,
            "mint_mcp_token": self._handle_mint_mcp_token,
            "list_mcp_tokens": self._handle_list_mcp_tokens,
            "revoke_mcp_token": self._handle_revoke_mcp_token,
        }
        handler = dispatch.get(action_id)
        if handler:
            return handler(param)
        return self.set_status(phantom.APP_ERROR, f"Unknown action: {action_id}")

    def _handle_test_connectivity(self, param: dict) -> bool:
        action_result = self.add_action_result(ActionResult(dict(param)))
        self.save_progress("Applying asset configuration...")

        # get_config(reload=True) re-reads mcp.conf + asset_overrides.json
        # (asset_overrides.json was written by initialize() above)
        config = get_config(reload=True)
        self.save_progress(f"Config loaded. {len(config.enabled_tools)} tools enabled.")

        # Build expected MCP endpoint URL using the correct SOAR handler path
        soar_host = self._base_url or "https://<this-soar-instance>"
        asset = self._asset_name or "<asset_name>"
        mcp_endpoint = build_mcp_endpoint(soar_host, asset)

        # If a base_url and token are configured, do a quick SOAR API health check
        if self._base_url and self._auth_token:
            try:
                import requests

                resp = requests.get(
                    f"{self._base_url}/rest/version",
                    headers={"ph-auth-token": self._auth_token},
                    verify=config.ssl_verify,
                    timeout=15,
                )
                if resp.status_code == 401:
                    return action_result.set_status(
                        phantom.APP_ERROR,
                        "SOAR API authentication failed (HTTP 401). Check auth_token.",
                    )
                if resp.status_code == 200:
                    version_info = resp.json()
                    self.save_progress(f"SOAR version: {version_info.get('version', 'unknown')}")
                else:
                    self.save_progress(f"SOAR API returned HTTP {resp.status_code} — check base_url.")
            except Exception as exc:
                self.debug_print(f"[MCP] SOAR API check failed: {exc}")
                self.save_progress("SOAR API check failed — verifying config only.")

        # Opening the store also runs any pending migration. A broken store
        # must be visible before the operator starts sending scoped requests.
        purged = 0
        if config.scoped_tokens_enabled:
            if TokenStore is None:
                return action_result.set_status(phantom.APP_ERROR, "Scoped token storage is unavailable.")
            try:
                purged = TokenStore.default().purge_expired()
                if purged:
                    self.save_progress(f"Purged {purged} expired/revoked MCP token(s).")
            except Exception as exc:
                self.debug_print(f"[MCP] Scoped token storage check failed: {exc}")
                return action_result.set_status(
                    phantom.APP_ERROR,
                    "Scoped token storage check failed. Check the local database, migration and debug log.",
                )

        posture = build_posture_report(config)
        action_result.add_data({
            "mcp_endpoint": mcp_endpoint,
            "enabled_tools": sorted(config.enabled_tools),
            "config_summary": config.to_summary_dict(),
            "security_posture": posture,
        })
        action_result.set_summary({
            "mcp_endpoint": mcp_endpoint,
            "enabled_tools": len(config.enabled_tools),
            "write_tools_enabled": config.write_tools_enabled,
            "tokens_purged": purged,
            "posture_risk_flags": len(posture["risk_flags"]),
        })
        return action_result.set_status(
            phantom.APP_SUCCESS,
            f"SOAR MCP Server configured. Endpoint: {mcp_endpoint}",
        )

    def _handle_get_mcp_config(self, param: dict) -> bool:
        action_result = self.add_action_result(ActionResult(dict(param)))
        self.save_progress("Loading mcp.conf...")

        config = get_config(reload=True)
        summary = config.to_summary_dict()

        soar_host = self._base_url or "https://<this-soar-instance>"
        asset = self._asset_name or "<asset_name>"
        mcp_endpoint = build_mcp_endpoint(soar_host, asset)

        # Include connection details so the widget can render copy-ready config.
        # Security: never include the real auth_token in the action result — it
        # would be persisted in the SOAR DB and rendered into the widget. The
        # widget uses a placeholder; the analyst pastes their own token.
        summary["mcp_endpoint"] = mcp_endpoint
        summary["base_url"] = self._base_url

        action_result.add_data(summary)
        action_result.set_summary({
            "enabled_tools": len(config.enabled_tools),
            "write_tools_enabled": config.write_tools_enabled,
            "max_results": config.max_results,
        })
        return action_result.set_status(phantom.APP_SUCCESS, "MCP config loaded successfully.")

    # ── Scoped MCP token actions (v1.5.0+) ────────────────────────────────

    def _handle_mint_mcp_token(self, param: dict) -> bool:
        action_result = self.add_action_result(ActionResult(dict(param)))
        if TokenStore is None:
            return action_result.set_status(
                phantom.APP_ERROR,
                "Token store unavailable (soar_mcp_tokens.py failed to import).")

        label = (param.get("label") or "").strip()
        soar_user_id = (param.get("soar_user_id") or "").strip()
        bound_token = (param.get("bound_soar_auth_token") or self._auth_token or "").strip()
        allowed_raw = (param.get("allowed_tools") or "").strip()
        try:
            lifetime_days = int(param.get("lifetime_days") or 90)
        except (TypeError, ValueError):
            lifetime_days = 90

        # Principal kind (SPEC-MCP, MCP-G01). Validate up front so an operator
        # gets a precise message instead of the generic "Mint failed".
        try:
            principal_type, agent_id = normalise_principal(
                param.get("principal_type"), param.get("agent_id"))
        except ValueError as exc:
            return action_result.set_status(phantom.APP_ERROR, str(exc))

        if not label:
            return action_result.set_status(phantom.APP_ERROR, "label is required.")
        if not soar_user_id:
            return action_result.set_status(phantom.APP_ERROR, "soar_user_id is required.")
        if not bound_token:
            return action_result.set_status(
                phantom.APP_ERROR,
                "No bound SOAR auth token provided and no asset auth_token configured. "
                "Provide bound_soar_auth_token explicitly.")

        allowed_tools = None
        if allowed_raw:
            req = [t.strip() for t in allowed_raw.split(",") if t.strip()]
            unknown = [t for t in req if t not in ALL_TOOLS]
            if unknown:
                return action_result.set_status(
                    phantom.APP_ERROR, f"Unknown tools in allow-list: {unknown}")
            allowed_tools = req

        try:
            store = TokenStore.default()
            minted = store.mint(
                label=label,
                soar_user_id=soar_user_id,
                soar_call_token=bound_token,
                allowed_tools=allowed_tools,
                lifetime_days=lifetime_days,
                principal_type=principal_type,
                agent_id=agent_id,
            )
        except ValueError as exc:
            # Precise operator feedback (e.g. broker token without read tools, MCP-L03).
            return action_result.set_status(phantom.APP_ERROR, str(exc))
        except Exception as exc:
            self.debug_print(f"[MCP] Mint failed: {exc}")
            return action_result.set_status(phantom.APP_ERROR, "Mint failed — see debug log for details.")

        # SPEC-MCP Phase 4.1: tools a broker asked for but cannot have (write/approval).
        dropped_tools = [t for t in (allowed_tools or []) if t not in (minted.allowed_tools or [])]
        dropped_note = (f" Not granted (brokers read only): {dropped_tools}." if dropped_tools else "")

        endpoint = build_mcp_endpoint(self._base_url or "", self._asset_name or "")
        cursor_snippet = json.dumps({
            "mcpServers": {
                "splunk-soar": {
                    "url": endpoint or "<MCP_ENDPOINT>",
                    "headers": {"ph-auth-token": "${env:SOAR_MCP_TOKEN}"},
                }
            }
        }, indent=2)

        # Security (issue #54): do NOT persist the raw token (or a shell export
        # containing it) in action_result.data — data.* is stored in the SOAR DB
        # and is queryable/retrievable long after mint, contradicting "shown
        # once". The raw token is surfaced only in the (prominent, one-time)
        # status message. The datapath keeps non-secret fields + an env-var
        # config snippet.
        action_result.add_data({
            "token_id": minted.id,
            "label": minted.label,
            "expires_at": minted.expires_at,
            "allowed_tools": minted.allowed_tools,
            "soar_user_id": minted.soar_user_id,
            "principal_type": minted.principal_type,
            "agent_id": minted.agent_id,
            "dropped_tools": dropped_tools,
            "mcp_endpoint": endpoint,
            "cursor_mcp_json_snippet": cursor_snippet,
        })
        action_result.set_summary({"token_id": minted.id, "label": minted.label,
                                   "principal_type": minted.principal_type})
        return action_result.set_status(
            phantom.APP_SUCCESS,
            f"Minted MCP token {minted.id} ({minted.principal_type}).{dropped_note} Copy the raw token now — it is shown only "
            f"this once and is NOT stored:\n\n{minted.raw_token}\n\n"
            f'Shell: export SOAR_MCP_TOKEN="{minted.raw_token}"')

    def _handle_list_mcp_tokens(self, param: dict) -> bool:
        action_result = self.add_action_result(ActionResult(dict(param)))
        if TokenStore is None:
            return action_result.set_status(
                phantom.APP_ERROR,
                "Token store unavailable (soar_mcp_tokens.py failed to import).")
        include_revoked = bool(param.get("include_revoked", False))
        try:
            tokens = TokenStore.default().list(include_revoked=include_revoked)
        except Exception as exc:
            self.debug_print(f"[MCP] List failed: {exc}")
            return action_result.set_status(phantom.APP_ERROR, "List failed — see debug log for details.")
        for t in tokens:
            action_result.add_data({
                "id": t.id, "label": t.label, "soar_user_id": t.soar_user_id,
                "allowed_tools": t.allowed_tools, "created_at": t.created_at,
                "expires_at": t.expires_at, "last_used_at": t.last_used_at,
                "revoked_at": t.revoked_at, "is_active": t.is_active,
                "principal_type": t.principal_type, "agent_id": t.agent_id,
            })
        action_result.set_summary({"token_count": len(tokens)})
        return action_result.set_status(
            phantom.APP_SUCCESS, f"Found {len(tokens)} MCP token(s).")

    def _handle_revoke_mcp_token(self, param: dict) -> bool:
        action_result = self.add_action_result(ActionResult(dict(param)))
        if TokenStore is None:
            return action_result.set_status(
                phantom.APP_ERROR,
                "Token store unavailable (soar_mcp_tokens.py failed to import).")
        token_id = (param.get("token_id") or "").strip()
        if not token_id:
            return action_result.set_status(phantom.APP_ERROR, "token_id is required.")
        try:
            ok = TokenStore.default().revoke(token_id)
        except Exception as exc:
            self.debug_print(f"[MCP] Revoke failed: {exc}")
            return action_result.set_status(phantom.APP_ERROR, "Revoke failed — see debug log for details.")
        if not ok:
            return action_result.set_status(
                phantom.APP_ERROR, f"Token {token_id} not found or already revoked.")
        action_result.add_data({"token_id": token_id, "revoked": True})
        action_result.set_summary({"token_id": token_id})
        return action_result.set_status(phantom.APP_SUCCESS, f"Token {token_id} revoked.")


if __name__ == "__main__":
    with open(sys.argv[1], encoding="utf-8") as fh:
        in_json = fh.read()
    parsed = json.loads(in_json)
    print(json.dumps(parsed, indent=4))
    connector = SoarMcpConnector()
    connector.print_progress_message = True
    ret_val = connector._handle_action(in_json, None)
    print(json.dumps(json.loads(ret_val), indent=4))
    sys.exit(0)
