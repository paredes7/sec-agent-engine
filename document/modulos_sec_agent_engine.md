# Especificación Técnica: Los 5 Módulos del Prototipo `sec-agent-engine` (Arquitectura Refinada)

**Proyecto de Grado:** Agente autónomo de inteligencia artificial para pruebas de seguridad en aplicaciones web basado en OWASP Top 10 (SQLi y XSS) guiado por contexto  
**Carrera:** Ingeniería de Sistemas — Facultad de Ciencias y Tecnología (UMSS)  
**Componente:** `sec-agent-engine` (Motor de Detección e Inteligencia Artificial)  

---

## 1. Visión General del Prototipo

El componente **`sec-agent-engine`** constituye el núcleo de ciberseguridad ofensiva e inteligencia artificial del proyecto. A diferencia de las herramientas DAST tradicionales que operan mediante fuerza bruta ciega sobre el navegador o arañas web genéricas, este motor implementa una estrategia **Bottom-Up guiada por contexto**, procesando contratos formales de interfaces de programación (OpenAPI/Swagger) y tablas documentales en Markdown para ejecutar auditorías dirigidas, deterministas y de bajo ruido.

### Diagrama de Flujo del Pipeline Integrado

```mermaid
flowchart LR
    M1["Módulo 1<br><b>Parser & Grafo de Estado</b><br>(OpenAPI + Auth + Deps)"]
    M2["Módulo 2<br><b>Motor HTTP & Baseline</b><br>(HTTPX + WAF/Throttling)"]
    M3["Módulo 3<br><b>Verificadores Diferenciales</b><br>(SQLi/XSS + Guardrails)"]
    M4["Módulo 4<br><b>Orquestador ReAct</b><br>(Cerebro IA + Memoria)"]
    M5["Módulo 5<br><b>API REST Microservicio</b><br>(FastAPI + Reporte Certeza)"]

    M1 -->|Contrato tipado y grafo de dependencias| M2
    M2 -->|Línea base y estado WAF| M3
    M3 -->|Primitivas deterministas y scoring| M4
    M4 -->|Conocimiento acumulado y decisiones| M3
    M4 -->|Hallazgos certificados y telemetría| M5
```

---

## 2. Detalle Exhaustivo de los 5 Módulos (Con Mejoras Profesionales)

```
                                      sec-agent-engine
 ┌────────────────────────────────────────────────────────────────────────────────────────┐
 │                                                                                        │
 │  ┌──────────────────────┐    ┌──────────────────────┐    ┌──────────────────────┐     │
 │  │      MÓDULO 1        │    │      MÓDULO 2        │    │      MÓDULO 3        │     │
 │  │                      │    │                      │    │                      │     │
 │  │ • Parser OpenAPI/MD  │───>│ • Motor HTTP (HTTPX) │───>│ • SQLi (Error/Bool)  │     │
 │  │ • Grafo Dependencias │    │ • Baseline Engine    │    │ • XSS Playwright DOM │     │
 │  │ • Flujos de Sesión   │    │ • WAF & Throttling   │    │ • Scoring de Certeza │     │
 │  │   [Mejora 1]         │    │   [Mejora 2]         │    │ • Guardrails Éticos  │     │
 │  └──────────────────────┘    └──────────────────────┘    │   [Mejoras 3 y 5]    │     │
 │                                                          └──────────┬───────────┘     │
 │                                                                     │                 │
 │                                                                     ▼                 │
 │                              ┌──────────────────────┐    ┌──────────────────────┐     │
 │                              │      MÓDULO 5        │    │      MÓDULO 4        │     │
 │                              │                      │    │                      │     │
 │                              │ • Microservicio REST │<───│ • Ciclo ReAct (LLM)  │     │
 │                              │ • Background Workers │    │ • Memoria Dinámica   │     │
 │                              │ • Reporte Multi-Nivel│    │ • Evasión Adaptativa │     │
 │                              │   (CWE/CVSS/Certeza) │    │   [Mejora 4]         │     │
 │                              └──────────────────────┘    └──────────────────────┘     │
 └────────────────────────────────────────────────────────────────────────────────────────┘
```

---

### Módulo 1: Ingesta, Parser de Contexto y Grafo de Estado (`app/parsers/`)

#### 1.1 Objetivo
Extraer, desglosar y estructurar la información del contrato técnico (**OpenAPI 3.0/3.1 en YAML/JSON** o tablas en **Markdown**), modelando no solo rutas aisladas sino también los **flujos de autenticación y dependencias entre endpoints** para permitir un escaneo con estado (*stateful*).

#### 1.2 Responsabilidades Técnicas
* Cargar y deserializar de forma segura contratos OpenAPI y Markdown.
* Extraer rutas, métodos HTTP, parámetros (query, path, header, body), tipos de datos, formatos (`email`, `uuid`, etc.) y esquemas de validación.
* Extraer metadatos semánticos (`summary`, `description`) para orientar el razonamiento del modelo de lenguaje.
* **[MEJORA PROFESIONAL 1] Grafo de Dependencias y Estado (*Stateful Scanning & Auth Flow*):**
  * **Identificación de Autenticación:** Detecta endpoints de inicio de sesión (ej. `/auth/login`, `/oauth/token`) y esquemas de seguridad (`BearerAuth`, `ApiKeyAuth`, `CookieAuth`).
  * **Modelado de Precondiciones:** Si un endpoint vulnerable requiere un recurso previo (ej. `GET /api/v1/orders/{order_id}` requiere que antes exista una orden), el parser modela la dependencia con `POST /api/v1/orders` para generar el identificador dinámico de prueba antes de lanzar la auditoría.

#### 1.3 Modelo Canónico con Grafo de Dependencias (Pydantic)
```python
from typing import List, Optional, Any, Dict
from pydantic import BaseModel

class ParameterDefinition(BaseModel):
    name: str
    location: str  # query, path, header, cookie, body
    data_type: str  # string, integer, number, boolean, array, object
    required: bool = False
    description: Optional[str] = None
    example: Optional[Any] = None

class AuthDependency(BaseModel):
    auth_type: str  # bearer, apiKey, basic, oauth2, sessionCookie
    token_endpoint: Optional[str] = None
    credentials_payload: Optional[Dict[str, str]] = None
    token_path_in_response: Optional[str] = None  # ej: "data.access_token"

class EndpointDefinition(BaseModel):
    path: str
    method: str
    summary: Optional[str] = None
    description: Optional[str] = None
    parameters: List[ParameterDefinition] = []
    request_body_schema: Optional[Dict[str, Any]] = None
    auth_required: bool = False
    auth_config: Optional[AuthDependency] = None
    depends_on: Optional[str] = None  # Ruta previa requerida para poblar IDs
```

#### 1.4 Tecnologías Clave
* **`PyYAML` (v6.0+):** Carga segura con `yaml.safe_load()`.
* **`pydantic` (v2.0+):** Validación de tipos, herencia de esquemas y consistencia de datos.

---

### Módulo 2: Motor HTTP Asíncrono, Línea Base y Detección de WAF (`app/core/`)

#### 2.1 Objetivo
Garantizar la interacción HTTP/HTTPS de alto rendimiento y bajo ruido con la aplicación objetivo, estableciendo una **Línea Base (*Baseline*)** de referencia y gestionando activamente las defensas del servidor (WAF y Rate Limiting).

#### 2.2 Responsabilidades Técnicas
* Sesiones asíncronas concurrentes mediante `httpx.AsyncClient` con pooling de conexiones y reintentos automáticos.
* **Cálculo de Línea Base (*Baseline*):** Peticiones benignas previas de calibración para registrar:
  * Código de estado legítimo (`200 OK`, `204`, etc.).
  * Latencia media ($\Delta t_{\text{base}}$) en $N$ muestras ($N \ge 3$).
  * Longitud del cuerpo en bytes y firma estructural del HTML/JSON.
* **[MEJORA PROFESIONAL 2] Detección de WAF y Ritmo Adaptativo (*Adaptive Throttling & Jitter*):**
  * **Inspección de Firmas de WAF:** Detecta cabeceras de cortafuegos como Cloudflare (`cf-ray`), AWS WAF (`x-amzn-waf-action`), ModSecurity, Nginx o imperva.
  * **Gestión de Respuestas 429 (`Too Many Requests`) y 403:** Si el servidor empieza a bloquear peticiones, activa inmediatamente un algoritmo de **retroceso exponencial con fluctuación aleatoria (*exponential backoff with jitter*)** entre 500ms y 2s.
  * **Notificación al Orquestador:** Alerta al Módulo 4 de que el WAF está activo para que alterne automáticamente a técnicas de ofuscación de payloads.

#### 2.3 Modelo de Datos de Línea Base y WAF
```python
from pydantic import BaseModel
from typing import Dict, Optional

class BaselineMetrics(BaseModel):
    endpoint_path: str
    http_method: str
    status_code: int
    mean_latency_ms: float
    body_length: int
    content_type: str
    headers: Dict[str, str]
    body_hash: str
    waf_detected: bool = False
    waf_vendor: Optional[str] = None  # ej: "Cloudflare", "ModSecurity"
    recommended_delay_seconds: float = 0.0
```

#### 2.4 Tecnologías Clave
* **`httpx` (v0.27+):** Motor asíncrono con soporte HTTP/2.
* **`asyncio`:** Control de semáforos para limitar concurrencia y evitar saturación del servidor auditado.

---

### Módulo 3: Algoritmos de Verificación Diferencial, Certeza y Guardrails (`app/verifiers/`)

#### 3.1 Objetivo
Demostrar la existencia de fallos de seguridad de forma matemática y reproducible, asignando un **Nivel de Certeza (*Confidence Scoring*)** explícito y aplicando **Guardrails Éticos** que impidan la ejecución de cargas dañinas.

#### 3.2 Submódulo SQLi con Guardrails
* **[MEJORA PROFESIONAL 5] Guardrails Éticos Ofensivos (*Strict Non-Destructive Payloads*):**
  * Antes de enviar cualquier vector de SQLi, el payload pasa por un filtro de sanitización interna que **prohíbe tajantemente sentencias destructivas**:
    ```python
    FORBIDDEN_KEYWORDS = ["DROP", "DELETE", "TRUNCATE", "UPDATE", "INSERT", "ALTER", "EXEC", "SHUTDOWN"]
    ```
  * Solo se autorizan operadores de lectura controlada (`SELECT`, `UNION SELECT` inocuo, `OR 1=1`, retardos temporales `SLEEP`).
* **Técnicas de Comprobación:**
  1. *Error-Based:* Regex contra catálogos multi-motor (MySQL, Postgres, SQLite, Oracle, MSSQL).
  2. *Boolean Differential:* Comparación de similitud estructural ($R_{\text{TRUE}} \approx R_{\text{Baseline}}$ vs $R_{\text{FALSE}} \neq R_{\text{Baseline}}$).
  3. *Time-Based:* Retardo verificado ($t \ge t_{\text{Baseline}} + t_{\text{sleep}} - \epsilon$).

#### 3.3 Submódulo XSS con Ejecución Headless (Playwright)
1. *Reflexión Contextual:* Inyección de canarios delimitados (`sec<tag>'"`).
2. *Verificación Dinámica en el DOM:*
   * Playwright instancia un navegador Chromium headless aislado.
   * Monitorea la ejecución en el motor V8 mediante interceptores de eventos:
     ```python
     page.on("dialog", lambda dialog: record_confirmed_xss(dialog))
     ```
   * Si se genera un evento de alerta/prompt en el DOM, **el falso positivo es 0%**.

#### 3.4 [MEJORA PROFESIONAL 3] Matriz de Certeza y Triangulación (*Confidence Scoring*)
Cada vulnerabilidad encontrada se etiqueta formalmente con su nivel de certeza:

| Nivel de Certeza | Porcentaje | Criterio de Verificación |
| :--- | :--- | :--- |
| **CONFIRMED** | **100%** | Ejecución real de JS en DOM (Playwright) o Error explícito de sintaxis SQL en la respuesta. |
| **HIGH** | **85%** | Análisis diferencial booleano concluyente ($>95\%$ TRUE y $<50\%$ FALSE con respecto al baseline). |
| **MEDIUM** | **60%** | Inyección basada en tiempo verificada en al menos dos intentos consecutivos. |
| **LOW (Revisión)**| **35%** | Anomalía en longitud de respuesta o reflexión parcial con caracteres sanitizados. |

#### 3.5 Tecnologías Clave
* **`playwright`:** Automatización de navegador para prueba real de XSS.
* **`difflib`:** Algoritmos de similitud de secuencias (*Gestalt pattern matching*).

---

### Módulo 4: Orquestador del Agente IA y Memoria de Sesión (`app/agent/`)

#### 4.1 Objetivo
Gobernar la toma de decisiones mediante un ciclo cognitivo **ReAct (*Reasoning + Acting*)**, optimizando las pruebas en base a una **Base de Conocimiento Dinámica (Memoria de Sesión)** que acumula aprendizajes durante la auditoría.

#### 4.2 [MEJORA PROFESIONAL 4] Memoria Contextual Dinámica (*Session Memory / Knowledge Base*)
A medida que el agente prueba los primeros endpoints, registra descubrimientos que condicionan el comportamiento futuro:
* **Motor de BD Identificado:** Si el endpoint 1 arrojó un error de PostgreSQL, el agente almacena: `detected_database: "PostgreSQL"`. Para los endpoints subsecuentes, **el agente omite payloads de Oracle, MSSQL o MySQL**, ahorrando hasta un $70\%$ de peticiones y tokens.
* **Reglas de WAF Aprendidas:** Si descubre que `' OR '1'='1` es bloqueado por el cortafuegos, el agente registra: `waf_blocks_raw_or: true`, obligando a usar codificación hexadecimal o comentarios alternativos (`/**/`) en las siguientes pruebas.

#### 4.3 Ciclo ReAct con Function Calling
```mermaid
sequenceDiagram
    participant LLM as Modelo IA (Gemini / Ollama)
    participant Memory as Memoria de Sesión
    participant Tools as Herramientas (Pasos 2 y 3)

    LLM->>Memory: Consultar contexto acumulado (DB detectada, WAF)
    Memory-->>LLM: Contexto: "PostgreSQL confirmado, WAF activo"
    LLM->>Tools: Invocar test_sqli(dialect="postgres", evasive=True)
    Tools-->>LLM: Observación: "Respuesta demoró 5012ms con pg_sleep(5)"
    LLM->>Memory: Registrar vulnerabilidad confirmada (Score: 100%)
```

#### 4.4 Tecnologías Clave
* **Google Gemini API / Ollama:** Inferencia cognitiva contextual.
* **Function Calling nativo:** Respuestas estructuradas en esquemas JSON libres de alucinaciones.

---

### Módulo 5: API REST del Microservicio y Encolado (`app/api/`)

#### 5.1 Objetivo
Exponer las capacidades del motor a través de una interfaz REST asíncrona de alto rendimiento en **FastAPI**, emitiendo telemetría en tiempo real y generando reportes finales con el desglose de certeza y comandos reproducibles.

#### 5.2 Estructura del Reporte Enriquecido con Certeza
```json
{
  "scan_id": "a5d8f3e2-8921-4f91-b3b0-2b1029c78102",
  "target_url": "http://target-api.local:8080",
  "vulnerabilities_found": [
    {
      "vulnerability": "SQL Injection (Boolean-Based)",
      "cwe": "CWE-89",
      "severity": "CRITICAL",
      "cvss_score": 9.8,
      "confidence": {
        "level": "HIGH",
        "score_percentage": 85,
        "justification": "Diferencial booleano cumplido: Similitud TRUE = 98.2%, Similitud FALSE = 14.1% respecto al baseline."
      },
      "affected_endpoint": {
        "path": "/api/v1/users/search",
        "method": "GET",
        "parameter": "username",
        "auth_used": "Bearer eyJhbGci..."
      },
      "waf_status": {
        "detected": true,
        "vendor": "ModSecurity",
        "evasion_technique_applied": "Inline SQL Comments (UN/**/ION)"
      },
      "evidence": {
        "baseline_latency_ms": 45.2,
        "reproduction_curl": "curl -X GET 'http://target-api.local:8080/api/v1/users/search?username=admin%27%20AND%201%3D1%20--' -H 'Authorization: Bearer eyJ...'"
      },
      "remediation": "Utilizar sentencias preparadas (Prepared Statements) en las consultas de base de datos."
    }
  ]
}
```

#### 5.3 Tecnologías Clave
* **`FastAPI` + `Uvicorn`:** Servidor ASGI asíncrono.
* **`BackgroundTasks` / Redis Worker:** Procesamiento desacoplado sin bloqueo de hilos web.

---

## 3. Estructura de Archivos del Repositorio `sec-agent-engine`

```text
sec-agent-engine/
│
├── document/
│   ├── modulos_sec_agent_engine.md         # [Este documento de especificación]
│   └── guia_estilos_arquitectura_software.md # [Guía comparativa de arquitecturas]
│
├── app/
│   ├── __init__.py
│   ├── main.py                             # MÓDULO 5: API REST y ciclo de vida FastAPI
│   ├── config.py                           # Parámetros de entorno y umbrales de certeza
│   │
│   ├── models/                             # Esquemas Pydantic
│   │   ├── endpoint.py                     # Definición de rutas, auth y dependencias (Módulo 1)
│   │   ├── baseline.py                     # Métricas base y estado de WAF (Módulo 2)
│   │   └── vulnerability.py                # Modelo de reporte y matriz de certeza (Módulo 5)
│   │
│   ├── parsers/                            # MÓDULO 1: Extracción de contexto y grafo
│   │   ├── openapi_parser.py               # Lector OpenAPI 3.0/3.1 y constructor de grafo
│   │   └── markdown_parser.py              # Lector de tablas Markdown complementarias
│   │
│   ├── core/                               # MÓDULO 2: Motor HTTP y WAF
│   │   ├── http_client.py                  # Cliente HTTPX asíncrono con jitter/backoff
│   │   ├── baseline_collector.py           # Calibración en reposo
│   │   └── waf_detector.py                 # Detección de firmas WAF y rate limits
│   │
│   ├── verifiers/                          # MÓDULO 3: Algoritmos deterministas
│   │   ├── guardrails.py                   # Filtro de seguridad ética anti-destrucción
│   │   ├── sqli_verifier.py                # Verificador Error, Boolean y Time-based
│   │   └── xss_verifier.py                 # Verificador de reflexión y Playwright DOM
│   │
│   └── agent/                              # MÓDULO 4: Inteligencia Artificial ReAct
│       ├── session_memory.py               # Base de conocimiento dinámica de la auditoría
│       ├── orchestrator.py                 # Máquina de estados ReAct
│       ├── tools.py                        # Adaptadores de herramientas para el LLM
│       └── prompts.py                      # Prompts de sistema con reglas y restricciones
│
├── tests/
│   ├── test_parser.py                      # Pruebas del Módulo 1 y dependencias
│   ├── test_baseline.py                    # Pruebas del Módulo 2 y WAF
│   ├── test_verifiers.py                   # Pruebas del Módulo 3 y guardrails
│   └── sample_openapi.yaml                 # Contrato OpenAPI de pruebas
│
├── requirements.txt
└── .env.example
```

---

## 4. Trazabilidad con los Objetivos del Perfil de Grado (UMSS)

| Módulo y Mejora Integrada | Objetivo Específico | Aporte Metodológico / Académico |
| :--- | :--- | :--- |
| **Módulo 1 + Grafo de Dependencias** | **Objetivo 1 y 2** | Supera la limitación de escaneo ciego mediante análisis estático y modelado de flujos autenticados. |
| **Módulo 2 + Detección de WAF** | **Objetivo 3** | Resiliencia operativa en entornos reales evitando bloqueos por peticiones masivas. |
| **Módulo 3 + Certeza & Guardrails** | **Objetivo 3 y 4** | Rigor científico mediante validación determinista con puntuación de certeza y ética ofensiva garantizada. |
| **Módulo 4 + Memoria de Sesión** | **Objetivo 3** | Demuestra el valor agregado de la IA: razonamiento adaptativo con ahorro masivo de cómputo y tokens. |
| **Módulo 5 + Reportes CWE/CVSS** | **Objetivo 4** | Integración del prototipo funcional con métricas de la industria listas para evaluación experimental. |
