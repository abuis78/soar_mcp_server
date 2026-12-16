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

    def invoke(self, name, identity=None, **args):
        return self.handler._handle_tools_call(
            {"name": name, "arguments": args}, self.client, self.cfg, identity)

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
