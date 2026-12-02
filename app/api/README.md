# `app/api/` — Módulo 5: Interfaz REST del Microservicio (FastAPI)

## Propósito
Actúa como el adaptador primario HTTP/REST de **`sec-agent-engine`**, permitiendo iniciar auditorías de forma no bloqueante (`202 Accepted`), consultar su progreso en tiempo real, descargar reportes JSON y cancelar trabajos en curso.

---

## Organización Modular
* [`exceptions.py`](./exceptions.py): Excepciones REST (`ApiModuleError`, `ScanNotFoundError`, `ScanNotReadyError`).
* [`job_manager.py`](./job_manager.py): `ScanJobManager` para ejecución en segundo plano con `asyncio.Task` y control de cancelación.
* [`dependencies.py`](./dependencies.py): Proveedores `Depends(...)` para `Settings` y `ScanJobManager`.
* [`routes_health.py`](./routes_health.py): Endpoint `GET /health`.
* [`routes_scans.py`](./routes_scans.py): Endpoints `/api/v1/scans` (JSON y upload multipart), `/status`, `/report` y `/cancel`.

---

## Arranque del Servidor REST
```powershell
.\.venv\Scripts\uvicorn.exe app.main:app --reload --port 8000
```
Documentación interactiva Swagger disponible en `http://localhost:8000/docs`.
