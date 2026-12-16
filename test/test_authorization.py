"""Boundary tests using synthetic records and a recording SOAR client."""
import unittest
from unittest.mock import Mock

from soar_mcp_config import ALL_TOOLS, McpServerConfig
from soar_mcp_handler import SoarMcpRestHandler


class AuthorizationTests(unittest.TestCase):
    def setUp(self):
        self.cfg = McpServerConfig(enabled_tools=set(ALL_TOOLS), allowed_labels=["public"],
                                   min_severity="medium")
        self.client = Mock()
        self.handler = dict.__new__(SoarMcpRestHandler)
        self.allowed = {"id": 7, "label": "public", "severity": "high"}

    def invoke(self, tool, identity=None, **args):
        return self.handler._handle_tools_call(
            {"name": tool, "arguments": args}, self.client, self.cfg, identity)

    def test_unverified_parent_stops_child_requests(self):
        for name in ("list_artifacts", "list_case_notes"):
            for reply in ((None, "timeout"), ([], None), ({}, None), TimeoutError(),
                          (dict(self.allowed, id=8), None), (dict(self.allowed, label="private"), None),
                          (dict(self.allowed, severity="low"), None), (dict(self.allowed, severity=[]), None)):
                with self.subTest(tool=name, parent=reply):
                    self.client.get.reset_mock()
                    self.client.get.side_effect = [reply]
                    self.assertTrue(self.invoke(name, case_id=7)["isError"])
                    self.client.get.assert_called_once_with("container/7")

    def test_permitted_parent_and_unrestricted_fast_path(self):
        self.client.get.side_effect = [(self.allowed, None), ([], None), ([], None)]
        self.assertFalse(self.invoke("list_case_notes", case_id=7)["isError"])
        self.cfg.allowed_labels, self.cfg.min_severity = [], ""
        self.assertFalse(self.invoke("list_case_notes", case_id=7)["isError"])
        self.assertEqual([c.args[0] for c in self.client.get.call_args_list],
                         ["container/7", "note", "note"])

    def test_case_denial_is_an_mcp_error(self):
        self.client.get.return_value = (dict(self.allowed, label="private"), None)
        self.assertTrue(self.invoke("get_case", case_id=7)["isError"])
        self.client.get.assert_called_once_with("container/7")

    def test_child_detail_uses_actual_parent_not_caller_hint(self):
        for tool, key in (("get_artifact", "artifact_id"), ("get_playbook_run", "run_id")):
            for parent in ({}, {"container": True}, {"container_id": 0},
                           {"container": 7, "container_id": 8}, {"container": 8}):
                with self.subTest(tool=tool, parent=parent):
                    record = dict(parent, name="PRIVATE", message="PRIVATE")
                    self.client.get.side_effect = [(record, None), (dict(self.allowed, id=8, label="other"), None)]
                    reply = self.invoke(tool, **{key: 21}, case_id=7)
                    self.assertTrue(reply["isError"])
                    self.assertNotIn("PRIVATE", str(reply))

    def test_allowed_child_parent_shapes(self):
        for parent in ({"container": 7}, {"container_id": 7}, {"container": {"id": 7}}):
            with self.subTest(parent=parent):
                self.client.get.side_effect = [(parent, None), (self.allowed, None)]
                self.assertFalse(self.invoke("get_artifact", artifact_id=21)["isError"])
                self.client.get.assert_called_with("container/7")
        self.client.get.side_effect = [({"container": 7}, None), (self.allowed, None)]
        self.assertFalse(self.invoke("get_playbook_run", run_id=21)["isError"])

    def test_action_history_requires_case_access(self):
        self.client.get.return_value = (dict(self.allowed, severity="low"), None)
        self.assertTrue(self.invoke("list_action_runs", case_id=7)["isError"])
        self.client.get.assert_called_once_with("container/7")

    def test_existing_case_writes_stop_before_policy_or_confirmation(self):
        self.cfg.require_confirmation = True
        self.cfg.policy_mode, self.cfg.policy_service_url = "service", "https://pm.invalid"
        for name in ("add_case_note", "update_case_status", "update_case_owner", "update_case_severity",
                     "create_artifact", "run_playbook", "delete_container"):
            key = "container_id" if name == "delete_container" else "case_id"
            for reply in ((dict(self.allowed, label="other"), None), (None, "timeout")):
                with self.subTest(tool=name, parent=reply):
                    self.client.reset_mock()
                    self.client.get.return_value = reply
                    result = self.invoke(name, **{key: 7}, playbook_name="Example", confirm=True)
                    self.assertTrue(result["isError"])
                    self.client.get.assert_called_once_with("container/7")
                    self.client.post.assert_not_called()
                    self.client.delete.assert_not_called()

    def test_allowed_write_and_scoped_creation(self):
        self.cfg.enable_test_harness = True
        self.client.get.return_value = (self.allowed, None)
        self.client.post.return_value = ({"id": 7}, None)
        self.assertFalse(self.invoke("add_case_note", case_id=7, note="ok")["isError"])
        self.client.post.reset_mock()
        for label, severity in (("private", "high"), ("public", "low")):
            self.assertTrue(self.invoke("create_container", label=label, severity=severity, name="x")["isError"])
        self.client.post.assert_not_called()
        self.assertFalse(self.invoke("create_container", label="public", severity="high", name="x")["isError"])

    def test_ambiguous_targets_and_implicit_automation_are_rejected(self):
        for args in ({"case_id": 7.9}, {"case_id": True}, {"case_id": "7"},
                     {"case_id": 7, "container_id": 8}, {"case_id": 7, "run_automation": "false"},
                     {"case_id": 7, "run_automation": True}):
            self.assertTrue(self.invoke("create_artifact", **args)["isError"])
        self.assertTrue(self.invoke("delete_container", container_id=7, confirm="false")["isError"])
        self.assertEqual(self.client.mock_calls, [])

    def test_registry_matches_schemas_and_handlers_and_rejects_missing_rules(self):
        from soar_mcp_authorization import PERMISSIONS, tool_denial
        from soar_mcp_tools import TOOL_SCHEMAS, _TOOL_HANDLERS
        self.assertEqual(set(PERMISSIONS), set(TOOL_SCHEMAS))
        self.assertEqual(set(PERMISSIONS), set(_TOOL_HANDLERS))
        self.cfg.enabled_tools.add("unregistered")
        self.assertIsNotNone(tool_denial("unregistered", self.cfg, None))

    def test_direct_dispatch_cannot_bypass_asset_or_token(self):
        from soar_mcp_tokens import Principal
        from soar_mcp_tools import call_tool
        self.cfg.enabled_tools.remove("get_case")
        for name in ("get_case", "list_artifacts"):
            out = call_tool(name, {"case_id": 7}, self.client, self.cfg,
                            principal=Principal(allowed_tools=frozenset({"get_case"})))
            self.assertTrue(out.startswith("⛔"))
        self.assertEqual(self.client.mock_calls, [])


class ScopedTokenIntegrationTests(unittest.TestCase):
    def test_asset_to_handler_authentication_and_revocation(self):
        import json
        import sys
        import tempfile
        from pathlib import Path
        from types import SimpleNamespace
        from unittest.mock import patch

        from soar_mcp_config import McpConfigLoader
        from soar_mcp_tokens import TokenStore

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "default").mkdir()
            (root / "default/mcp.conf").write_text("[server]\nbase_url = https://soar.invalid\n")
            with patch.dict(sys.modules, {
                "phantom": Mock(), "phantom.app": Mock(),
                "phantom.base_connector": SimpleNamespace(BaseConnector=object),
                "phantom.action_result": Mock(),
            }):
                import soar_mcp_connector as connector
            asset = connector.SoarMcpConnector()
            asset._asset_name = "test"
            asset.debug_print = Mock()
            with patch.object(connector, "__file__", str(root / "connector.py")), patch.object(connector, "get_config"):
                asset._write_asset_overrides({"scoped_tokens_enabled": True, "scoped_tokens_required": True})

            cfg = McpConfigLoader(root).load()
            self.assertTrue(cfg.scoped_tokens_required)
            self.assertTrue(cfg.scoped_tokens_enabled)
            path = root / "local/mcp_tokens.sqlite3"
            admin, worker = TokenStore(path), TokenStore(path)
            token = admin.mint(label="test", soar_user_id="user", soar_call_token="dummy", allowed_tools=["get_case"])

            def request(value):
                return SoarMcpRestHandler(SimpleNamespace(
                    method="POST", META={"HTTP_PH_AUTH_TOKEN": value},
                    body=json.dumps({"jsonrpc": "2.0", "method": "tools/list", "id": 1}).encode()))

            with patch("soar_mcp_handler.get_config", return_value=cfg), patch.object(TokenStore, "default", return_value=worker):
                self.assertIn("error", request("legacy"))
                self.assertIn("error", request("soarmcp_unknown"))
                tools = request(token.raw_token)["result"]["tools"]
                self.assertEqual([item["name"] for item in tools], ["get_case"])
                self.assertTrue(admin.revoke(token.id))
                self.assertIn("error", request(token.raw_token))
                cfg.scoped_tokens_required = False
                with patch.object(worker, "verify", side_effect=OSError("store unavailable")):
                    self.assertIn("error", request(token.raw_token))

    def test_invalid_config_does_not_restore_default_reads(self):
        from unittest.mock import patch
        with patch("soar_mcp_handler.get_config", side_effect=ValueError("invalid config")):
            self.assertIn("error", SoarMcpRestHandler())
