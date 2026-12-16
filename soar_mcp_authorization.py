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
