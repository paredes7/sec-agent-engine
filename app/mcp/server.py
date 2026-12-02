"""Adaptador primario MCP (Model Context Protocol Server) para sec-agent-engine."""

import argparse
from typing import Any, Dict, List, Optional

from mcp.server.mcpserver import MCPServer

from app.mcp.audit_handlers import (
    run_context_guided_audit_handler,
    verify_sqli_parameter_handler,
    verify_xss_parameter_handler,
)
from app.mcp.context_handlers import (
    collect_endpoint_baseline_handler,
    parse_api_context_handler,
)


def create_mcp_server() -> MCPServer:
    """Construye y registra todas las herramientas deterministas en MCPServer."""
    mcp = MCPServer(
        name="sec-agent-engine",
        title="Sec-Agent Security Engine MCP",
        description=(
            "Herramientas éticas deterministas de análisis contextual, calibración de línea base "
            "y verificación de SQL Injection (CWE-89) y Cross-Site Scripting (CWE-79)."
        ),
        instructions=(
            "Usa parse_api_context primero para descubrir endpoints y grafo de dependencias; "
            "luego calibra o verifica parámetros específicos respetando pruebas no destructivas."
        ),
    )

    @mcp.tool()
    async def parse_api_context(content: str, source_format: str = "openapi") -> Dict[str, Any]:
        """Extrae endpoints, parámetros, autenticación y grafo de estado desde OpenAPI o Markdown."""
        return await parse_api_context_handler(content=content, source_format=source_format)

    @mcp.tool()
    async def collect_endpoint_baseline(
        base_url: str,
        path: str,
        method: str = "GET",
        param_names: Optional[List[str]] = None,
        samples: int = 3,
    ) -> Dict[str, Any]:
        """Mide código HTTP, latencia estadística y detección WAF de un endpoint bajo tráfico normal."""
        return await collect_endpoint_baseline_handler(
            base_url=base_url,
            path=path,
            method=method,
            param_names=param_names,
            samples=samples,
        )

    @mcp.tool()
    async def verify_sqli_parameter(
        base_url: str,
        path: str,
        method: str,
        param_name: str,
        param_location: str = "query",
        param_type: str = "string",
        enable_time_based: bool = False,
    ) -> Dict[str, Any]:
        """Verifica SQL Injection (Error-Based, Boolean Differential y Time-Based) con guardrails."""
        return await verify_sqli_parameter_handler(
            base_url=base_url,
            path=path,
            method=method,
            param_name=param_name,
            param_location=param_location,
            param_type=param_type,
            enable_time_based=enable_time_based,
        )

    @mcp.tool()
    async def verify_xss_parameter(
        base_url: str,
        path: str,
        method: str,
        param_name: str,
        param_location: str = "query",
        param_type: str = "string",
        use_playwright: bool = False,
    ) -> Dict[str, Any]:
        """Verifica Cross-Site Scripting por contexto sintáctico y opcionalmente Playwright DOM."""
        return await verify_xss_parameter_handler(
            base_url=base_url,
            path=path,
            method=method,
            param_name=param_name,
            param_location=param_location,
            param_type=param_type,
            use_playwright=use_playwright,
        )

    @mcp.tool()
    async def run_context_guided_audit(
        content: str,
        source_format: str = "openapi",
        base_url_override: str = "",
        use_heuristic: bool = True,
    ) -> Dict[str, Any]:
        """Ejecuta la auditoría completa guiada por contexto sobre un contrato OpenAPI o Markdown."""
        return await run_context_guided_audit_handler(
            content=content,
            source_format=source_format,
            base_url_override=base_url_override,
            use_heuristic=use_heuristic,
        )

    return mcp


def main() -> None:
    """Punto de entrada CLI para levantar el servidor MCP (stdio o streamable-http)."""
    parser = argparse.ArgumentParser(description="Sec-Agent Engine MCP Server")
    parser.add_argument(
        "--transport",
        choices=["stdio", "streamable-http", "sse"],
        default="stdio",
        help="Transporte MCP a utilizar (por defecto: stdio).",
    )
    args = parser.parse_args()
    server = create_mcp_server()
    server.run(transport=args.transport)


if __name__ == "__main__":
    main()
