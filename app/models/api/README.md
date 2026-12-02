# `app/models/api/` — Modelos REST del Microservicio (Módulo 5)

## Propósito
Define los DTOs de entrada y salida expuestos por la API REST en FastAPI para iniciar auditorías, consultar su estado en vivo y reportar la salud del servicio.

---

## Estructura de Archivos

| Archivo | Entidades | Responsabilidad |
| :--- | :--- | :--- |
| [`scan_request.py`](./scan_request.py) | `ScanCreateRequest` | Solicitud de auditoría con contrato, URL objetivo y opciones de motor. |
| [`scan_job.py`](./scan_job.py) | `ScanJobState`, `ScanCreateResponse`, `ScanStatusResponse`, `ScanJobRecord`, `HealthResponse` | Ciclo de vida asíncrono (`PENDING`..`COMPLETED`) y estado de salud. |
