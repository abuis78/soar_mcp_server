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
