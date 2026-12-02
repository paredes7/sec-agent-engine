"""Pruebas unitarias para el adaptador MCP en app/mcp/."""

from pathlib import Path

import httpx
import pytest

from app.mcp import (
    collect_endpoint_baseline_handler,
    create_mcp_server,
    parse_api_context_handler,
    run_context_guided_audit_handler,
    verify_sqli_parameter_handler,
    verify_xss_parameter_handler,
)

pytestmark = pytest.mark.unit


async def test_mcp_server_registers_all_expected_tools() -> None:
    """Verifica que MCPServer registra las 5 herramientas esperadas."""
    server = create_mcp_server()
    tools = await server.list_tools()
    tool_names = {tool.name for tool in tools}
    assert tool_names == {
        "parse_api_context",
        "collect_endpoint_baseline",
        "verify_sqli_parameter",
        "verify_xss_parameter",
        "run_context_guided_audit",
    }


async def test_mcp_parse_and_baseline_handlers(sample_openapi_path: Path) -> None:
    """Prueba parseo OpenAPI y calibración de baseline vía handlers MCP."""
    yaml_text = sample_openapi_path.read_text(encoding="utf-8")
    parsed = await parse_api_context_handler(yaml_text, source_format="openapi")
    assert parsed["title"] == "SecAgent Lab Vulnerable API"
    assert len(parsed["endpoints"]) == 7

    transport = httpx.MockTransport(lambda r: httpx.Response(200, json={"ok": True}))
    baseline = await collect_endpoint_baseline_handler(
        base_url="http://app.local",
        path="/api/products/search",
        method="GET",
        param_names=["q"],
        samples=2,
        transport=transport,
    )
    assert baseline["status_code"] == 200
    assert baseline["sample_count"] == 2


async def test_mcp_sqli_xss_and_audit_handlers() -> None:
    """Prueba verificación SQLi, XSS y auditoría completa a través de los handlers MCP."""
    def vuln_handler(request: httpx.Request) -> httpx.Response:
        q = request.url.params.get("q", "")
        if "'" in q and "secagnt" not in q:
            return httpx.Response(500, text="ERROR: syntax error at or near \"'\" (pg_query())")
        if "secagnt" in q or "<img" in q:
            return httpx.Response(200, headers={"Content-Type": "text/html"}, text=f"<div>{q}</div>")
        return httpx.Response(200, headers={"Content-Type": "text/html"}, text="<div>ok</div>")

    transport = httpx.MockTransport(vuln_handler)

    sqli_res = await verify_sqli_parameter_handler(
        base_url="http://app.local",
        path="/search",
        method="GET",
        param_name="q",
        transport=transport,
    )
    assert sqli_res["vulnerable"] is True
    assert sqli_res["detected_dbms"] == "PostgreSQL"

    xss_res = await verify_xss_parameter_handler(
        base_url="http://app.local",
        path="/search",
        method="GET",
        param_name="q",
        use_playwright=False,
        transport=transport,
    )
    assert xss_res["vulnerable"] is True
    assert xss_res["finding"]["cwe_id"] == "CWE-79"

    md_contract = """
# Mini MCP API
Base URL: http://app.local
| Método | Ruta | Parámetros | Autenticación |
| :--- | :--- | :--- | :--- |
| GET | /search | q (query:string*) | Pública |
"""
    audit_res = await run_context_guided_audit_handler(
        content=md_contract,
        source_format="markdown",
        use_heuristic=True,
        transport=transport,
    )
    assert audit_res["detected_dbms"] == "PostgreSQL"
    assert len(audit_res["findings"]) >= 1
