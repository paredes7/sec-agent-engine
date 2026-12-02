"""Adaptador MCP (Model Context Protocol Server) para sec-agent-engine."""

from app.mcp.audit_handlers import (
    run_context_guided_audit_handler,
    verify_sqli_parameter_handler,
    verify_xss_parameter_handler,
)
from app.mcp.context_handlers import (
    collect_endpoint_baseline_handler,
    parse_api_context_handler,
)
from app.mcp.server import create_mcp_server

__all__ = [
    "collect_endpoint_baseline_handler",
    "create_mcp_server",
    "parse_api_context_handler",
    "run_context_guided_audit_handler",
    "verify_sqli_parameter_handler",
    "verify_xss_parameter_handler",
]
