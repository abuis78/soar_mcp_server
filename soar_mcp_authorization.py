"""Shared authorization decisions for SOAR MCP tools."""

from __future__ import annotations

from soar_mcp_config import McpServerConfig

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
    if err or not isinstance(case, dict) or case.get("id") != case_id:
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


_CASE_WRITES = frozenset({
    "add_case_note", "create_artifact", "run_playbook", "update_case_owner",
    "update_case_severity", "update_case_status",
})


def write_case_id(tool: str, args: dict) -> int | None:
    """Only case-bound tools can supply a case for policy enrichment or notification."""
    if tool == "delete_container":
        return args.get("container_id")
    if tool in _CASE_WRITES:
        return args.get("case_id")
    return None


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

    if tool == "create_container":
        label = args.get("label") or config.test_container_label or "test"
        severity = args.get("severity") or "low"
        if not isinstance(label, str) or not isinstance(severity, str):
            return _SCOPE_UNKNOWN
        if not case_in_scope({"label": label.strip(), "severity": severity.strip()}, config):
            return _SCOPE_DENIED
    if tool in _CASE_WRITES or tool == "delete_container":
        key = "container_id" if tool == "delete_container" else "case_id"
        case_id = write_case_id(tool, args)
        if case_id is None:
            return f"Error: {key} must be a positive integer."
        if any(args.get(k, case_id) != case_id for k in ("case_id", "container_id")):
            return "Error: Conflicting case identifiers."
        return check_case_scope(client, config, case_id)
    return None
