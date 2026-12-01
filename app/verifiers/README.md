# `app/verifiers/` — Módulo 3: Verificadores Deterministas y Guardrails Éticos

## Propósito
Contiene los algoritmos matemáticos, estructurales y de ejecución en navegador real encargados de **comprobar con certeza científica** si un endpoint es vulnerable a **SQL Injection (CWE-89)** o **Cross-Site Scripting (CWE-79)**, eliminando las conjeturas y los falsos positivos.

---

## Responsabilidades
* **Guardrails Éticos Ofensivos:** Filtrar y bloquear cualquier payload antes de su envío si contiene sentencias destructivas o modificadoras de estado (`DROP`, `DELETE`, `TRUNCATE`, `UPDATE`, `INSERT`, `ALTER`, `EXEC`).
* **Verificación de SQLi:**
  * *Error-Based:* Análisis por expresiones regulares de errores nativos de motores SQL (PostgreSQL, MySQL, SQLite, MSSQL, Oracle).
  * *Boolean Differential:* Comparación matemática de similitud respecto al *Baseline* entre mutaciones `TRUE` y `FALSE`.
  * *Time-Based Blind:* Medición estadística de retardos condicionales (`SLEEP`, `pg_sleep`).
* **Verificación de XSS:**
  * Análisis contextual de reflexión de caracteres especiales sin escapar.
  * Validación dinámica en entorno aislado con navegador *headless* (**Playwright**) interceptando eventos reales del DOM (`dialog`).
* **Matriz de Certeza (*Confidence Scoring*):** Asignación formal de puntaje (`CONFIRMED 100%`, `HIGH 85%`, `MEDIUM 60%`, `LOW 35%`).

---

## Dependencias y Límites
* **Depende de:** `app/core/` (para enviar las sondas HTTP) y `app/models/`.
* **No toma decisiones estratégicas de alto nivel:** Ejecuta pruebas deterministas invocadas por el orquestador del Módulo 4.

---

## Archivos Previstos
* `guardrails.py`: Validador estricto anti-destrucción de payloads.
* `sqli_verifier.py`: Pruebas diferenciales, basadas en errores y en tiempo para SQLi.
* `xss_verifier.py`: Pruebas de reflexión y verificación DOM con Playwright.
