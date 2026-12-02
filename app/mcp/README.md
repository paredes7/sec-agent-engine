# `app/mcp/` — Adaptador MCP (Model Context Protocol Server)

## Propósito
Expone las capacidades deterministas de los Módulos 1, 2, 3 y 4 como herramientas estándar del protocolo **MCP (`mcp.server.mcpserver.MCPServer`)**, permitiendo que clientes de IA externos (Antigravity, Claude Desktop, Cursor, VS Code) ejecuten auditorías usando su propio modelo de lenguaje sin requerir una API Key adicional.

---

## Arquitectura Hexagonal
Es un **Adaptador Primario** hermano de `app/api/` (FastAPI): no duplica lógica de detección ni parsing; delega todo al núcleo interno.

---

## Archivos del Paquete

| Archivo | Responsabilidad |
| :--- | :--- |
| [`context_handlers.py`](./context_handlers.py) | Handlers de ingesta OpenAPI/Markdown y calibración de línea base. |
| [`audit_handlers.py`](./audit_handlers.py) | Handlers de verificación SQLi, XSS y auditoría completa guiada por contexto. |
| [`server.py`](./server.py) | Instancia `MCPServer`, registro de las 5 `@mcp.tool()` y CLI (`stdio` / `streamable-http`). |

---

## Ejecución del Servidor MCP
```powershell
# Transporte stdio (para Claude Desktop / Cursor / Antigravity)
.\.venv\Scripts\python.exe -m app.mcp --transport stdio

# Transporte HTTP Streamable
.\.venv\Scripts\python.exe -m app.mcp --transport streamable-http
```
