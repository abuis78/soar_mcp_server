"""Shared authorization decisions for SOAR MCP tools."""

from __future__ import annotations

from dataclasses import dataclass
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from soar_mcp_config import McpServerConfig


@dataclass(frozen=True)
class Permission:
    operation: str
    resource: str

    def __post_init__(self):
        valid = {
            "read": {"global", "case_id", "case", "collection", "parent"},
            "write": {"global", "case_id", "container_id", "new_case"},
            "gate": {"held"},
        }
        if self.resource not in valid.get(self.operation, set()):
            raise ValueError("Unknown tool authorization rule")


# No implicit permissions. Global means independent of a case, still subject to
# asset, token, principal, policy and tool-specific restrictions.
PERMISSIONS = {
    "list_cases": Permission("read", "collection"),
    "get_case": Permission("read", "case"),
    "search_cases": Permission("read", "collection"),
    "list_artifacts": Permission("read", "case_id"),
    "get_artifact": Permission("read", "parent"),
    "list_case_notes": Permission("read", "case_id"),
    "list_playbooks": Permission("read", "global"),
    "get_playbook_run": Permission("read", "parent"),
    "list_action_runs": Permission("read", "case_id"),
    "list_users": Permission("read", "global"),
    "get_soar_info": Permission("read", "global"),
    "add_case_note": Permission("write", "case_id"),
    "run_playbook": Permission("write", "case_id"),
    "update_case_status": Permission("write", "case_id"),
    "update_case_severity": Permission("write", "case_id"),
    "update_case_owner": Permission("write", "case_id"),
    "create_artifact": Permission("write", "case_id"),
    "list_apps": Permission("read", "global"),
    "list_assets": Permission("read", "global"),
    "get_action_schema": Permission("read", "global"),
    "export_playbook": Permission("read", "global"),
    "import_playbook": Permission("write", "global"),
    "create_container": Permission("write", "new_case"),
    "delete_container": Permission("write", "container_id"),
    "resolve_playbook_current_id": Permission("read", "global"),
    "get_playbook_identity_map": Permission("read", "global"),
    "get_playbook_coa_summary": Permission("read", "global"),
    "list_playbook_nodes": Permission("read", "global"),
    "list_playbook_edges": Permission("read", "global"),
    "check_saved_generated_python_drift": Permission("read", "global"),
    "check_datapath_selectability": Permission("read", "global"),
    "diff_playbook_versions": Permission("read", "global"),
    "verify_layout_only_change": Permission("read", "global"),
    "validate_playbook_bundle": Permission("read", "global"),
    "check_visual_editor_compat": Permission("read", "global"),
    "save_playbook_layout_only": Permission("write", "global"),
    "generate_mcp_client_config": Permission("read", "global"),
    "diagnose_soar_mcp_environment": Permission("read", "global"),
    "detect_soar_capabilities": Permission("read", "global"),
    "audit_visual_playbook": Permission("read", "global"),
    "list_custom_functions": Permission("read", "global"),
    "get_custom_function": Permission("read", "global"),
    "detect_custom_function_capabilities": Permission("read", "global"),
    "create_custom_function_draft": Permission("write", "global"),
    "update_custom_function_draft": Permission("write", "global"),
    "approve_action": Permission("gate", "held"),
}

ALL_TOOLS = list(PERMISSIONS)
READ_ONLY_TOOLS = frozenset(k for k, v in PERMISSIONS.items() if v.operation == "read")
WRITE_TOOLS = frozenset(k for k, v in PERMISSIONS.items() if v.operation == "write")
GATE_TOOLS = frozenset(k for k, v in PERMISSIONS.items() if v.operation == "gate")


@dataclass(frozen=True)
class Denial:
    reason: str
    message: str


def scoped_human(identity) -> bool:
    return (getattr(identity, "principal_type", None) == "mensch"
            and not getattr(identity, "legacy", False)
            and bool(getattr(identity, "token_id", None))
            and bool((getattr(identity, "soar_user_id", None) or "").strip()))


def tool_denial(tool: str, config: McpServerConfig, identity) -> Denial | None:
    """Shared by discovery, request dispatch and approval redemption."""
    rule = PERMISSIONS.get(tool)
    if rule is None:
        return Denial("disabled", f"Unknown tool '{tool}'. Call tools/list to see available tools.")
    if tool not in config.enabled_tools:
        return Denial("disabled", f"Tool '{tool}' is disabled. Check asset settings and run Test Connectivity.")
    if getattr(identity, "valid", True) is not True:
        return Denial("scoped", "Invalid scoped token.")
    if config.scoped_tokens_required and not getattr(identity, "token_id", None):
        return Denial("scoped", "This server requires a scoped token.")
    allowed = getattr(identity, "allowed_tools", None)
    if allowed is not None and (not isinstance(allowed, (list, frozenset)) or tool not in allowed):
        return Denial("scoped", f"Tool '{tool}' is not in this MCP token's allow-list.")
    kind = getattr(identity, "principal_type", "mensch")
    if kind not in ("mensch", "agent", "broker"):
        return Denial("principal", "Unrecognized principal type.")
    if kind == "broker" and rule.operation != "read":
        return Denial("broker_write", f"Tool '{tool}' is not a read tool. Only human analysts can approve.")
    if rule.operation == "gate" and not scoped_human(identity):
        return Denial("human_only", f"Tool '{tool}' requires human analysts with a scoped MCP token.")
    if kind == "agent" and rule.operation == "read" and tool not in config.agent_read_exceptions:
        return Denial("use_tool_broker", f"USE_TOOL_BROKER — Read '{tool}' through the Tool Broker "
                      f"(agent_id={identity.agent_id}).")
    return None


def write_case_id(tool: str, args: dict) -> int | None:
    """Only case-bound writes supply a case for enrichment or notification."""
    rule = PERMISSIONS[tool]
    if rule.operation == "write" and rule.resource in ("case_id", "container_id"):
        return args.get(rule.resource)
    return None


_SEVERITY = {"high": 4, "medium": 3, "low": 2, "informational": 1}
_SCOPE_DENIED = "Error: Case is outside the MCP-allowed scope (label/severity restriction)."
_SCOPE_UNKNOWN = "Error: Cannot verify parent case access. Request denied."


def scope_required(config: McpServerConfig) -> bool:
    return bool(config.min_severity or config.allowed_labels)


def case_in_scope(case: dict, config: McpServerConfig) -> bool:
    if not isinstance(case, dict):
        return False
    if config.allowed_labels and case.get("label") not in config.allowed_labels:
        return False
    if config.min_severity:
        severity = case.get("severity")
        minimum = _SEVERITY.get(config.min_severity)
        if not isinstance(severity, str) or not minimum or _SEVERITY.get(severity.lower(), 0) < minimum:
            return False
    return True


def check_case_scope(client, config: McpServerConfig, case_id: int) -> str | None:
    """Return a safe denial on any failure to verify a restricted parent."""
    if not scope_required(config):
        return None
    if type(case_id) is not int or case_id <= 0:
        return _SCOPE_UNKNOWN
    try:
        case, err = client.get(f"container/{case_id}")
    except Exception:
        return _SCOPE_UNKNOWN
    if err or not isinstance(case, dict) or type(case.get("id")) is not int or case["id"] != case_id:
        return _SCOPE_UNKNOWN
    return None if case_in_scope(case, config) else _SCOPE_DENIED


def check_child_scope(client, config: McpServerConfig, record: dict) -> str | None:
    """Authorize the parent on the very record being returned, never a caller hint."""
    if not scope_required(config):
        return None
    ids = []
    for key in ("container", "container_id"):
        if key not in record:
            continue
        value = record[key]
        if isinstance(value, dict):
            value = value.get("id")
        if type(value) is not int or value <= 0:
            return _SCOPE_UNKNOWN
        ids.append(value)
    if len(set(ids)) != 1:
        return _SCOPE_UNKNOWN
    return check_case_scope(client, config, ids[0])


def check_write_scope(tool: str, args: dict, client, config: McpServerConfig) -> str | None:
    """Authorize the actual target before enrichment, approvals or confirmation."""
    for flag in ("confirm", "force", "dry_run", "run_automation", "draft_mode"):
        if flag in args and type(args[flag]) is not bool:
            return f"Error: {flag} must be a boolean."
    for key in ("case_id", "container_id", "playbook_id"):
        if key in args and (type(args[key]) is not int or args[key] <= 0):
            return f"Error: {key} must be a positive integer."
    if tool == "create_artifact" and args.get("run_automation"):
        return "Error: Implicit automation is disabled. Use a separately authorized playbook."

    rule = PERMISSIONS.get(tool)
    if rule is None or rule.operation != "write":
        return "Error: Not an authorized write tool."
    if rule.resource == "new_case":
        label = args.get("label") or config.test_container_label or "test"
        severity = args.get("severity") or "low"
        if not isinstance(label, str) or not isinstance(severity, str):
            return _SCOPE_UNKNOWN
        if not case_in_scope({"label": label.strip(), "severity": severity.strip()}, config):
            return _SCOPE_DENIED
    if rule.resource in ("case_id", "container_id"):
        key = rule.resource
        case_id = write_case_id(tool, args)
        if case_id is None:
            return f"Error: {key} must be a positive integer."
        if any(args.get(k, case_id) != case_id for k in ("case_id", "container_id")):
            return "Error: Conflicting case identifiers."
        return check_case_scope(client, config, case_id)
    return None
