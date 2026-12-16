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
