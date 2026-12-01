# `app/agent/` — Módulo 4: Orquestador IA (Ciclo ReAct) y Memoria de Sesión

## Propósito
Implementa el cerebro cognitivo de **`sec-agent-engine`**. Utiliza un Modelo de Lenguaje (LLM) operando bajo el paradigma **ReAct (*Reasoning + Acting*)** para analizar la semántica de cada endpoint, seleccionar los vectores de prueba más pertinentes, interpretar observaciones y adaptar la estrategia en tiempo real.

---

## Responsabilidades
* Ejecutar el bucle iterativo **Pensamiento $\rightarrow$ Acción (*Tool Calling*) $\rightarrow$ Observación $\rightarrow$ Decisión**.
* Exponer las primitivas deterministas de `app/verifiers/` como herramientas (*tools*) invocables por el LLM en formato estructurado.
* **Memoria Contextual Dinámica (*Session Memory*):** Almacenar hallazgos acumulados durante una misma auditoría (ej. motor de base de datos detectado o reglas WAF bloqueadas) para evitar pruebas redundantes y reducir consumo de tokens y tiempo.
* **Evasión Adaptativa:** Mutar payloads (codificación, comentarios SQL alternativos) cuando `app/core/` reporta bloqueos por WAF.

---

## Dependencias y Límites
* **Depende de:** `app/models/`, `app/core/` y `app/verifiers/`.
* **Adaptabilidad (Arquitectura Hexagonal):** La comunicación con el proveedor de LLM (Gemini API o modelo local vía Ollama) debe abstraerse para permitir intercambiar modelos sin alterar el ciclo ReAct.

---

## Archivos Previstos
* `orchestrator.py`: Máquina de estados del ciclo ReAct y control máximo de iteraciones.
* `session_memory.py`: Base de conocimiento compartida durante el ciclo de vida del escaneo.
* `tools.py`: Adaptadores e interfaces JSON Schema de herramientas para el LLM.
* `prompts.py`: *System prompts* con reglas de seguridad, formato de razonamiento y restricciones éticas.
