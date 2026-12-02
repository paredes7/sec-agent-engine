# `app/models/agent/` — Modelos del Orquestador IA (Módulo 4)

## Propósito
Define las estructuras Pydantic de decisión cognitiva, trazabilidad ReAct y resumen consolidado de auditoría producidas por `app/agent/`.

---

## Estructura de Archivos

| Archivo | Entidad | Responsabilidad |
| :--- | :--- | :--- |
| [`reasoning.py`](./reasoning.py) | `AgentDecision`, `ReActStep` | Decisión JSON del LLM y registro auditable Pensamiento $\rightarrow$ Acción $\rightarrow$ Observación. |
| [`scan_summary.py`](./scan_summary.py) | `ScanSummary` | Resumen consolidado con hallazgos, trazas ReAct, SGBD detectado, estado WAF y métricas. |
