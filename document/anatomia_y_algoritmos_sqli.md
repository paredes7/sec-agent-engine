# Anatomía Interna de SQL Injection (SQLi) y Algoritmos de Detección en `sec-agent-engine`

**Documento Técnico de Profundización**
**Proyecto de Grado:** Agente autónomo de inteligencia artificial para pruebas de seguridad en aplicaciones web basado en OWASP Top 10 (SQLi y XSS) guiado por contexto
**Estándar de Referencia:** CWE-89 (*Improper Neutralization of Special Elements used in an SQL Command*) / OWASP WSTG
**Ubicación:** `sec-agent-engine/document/anatomia_y_algoritmos_sqli.md`

---

## 1. ¿Qué ocurre realmente "por dentro" en una Inyección SQL?

Una vulnerabilidad **SQL Injection (SQLi)** no es un error de la base de datos ni de la red; es un fallo arquitectónico en la capa de aplicación donde **se mezclan dos planos que deberían estar estrictamente separados**:

1. **Plano de Control (Código):** La estructura gramatical de la consulta SQL escrita por el programador (`SELECT`, `FROM`, `WHERE`, `AND`, operadores lógicos).
2. **Plano de Datos (Input del Usuario):** Valores literales (un nombre, un correo, un ID) que el usuario envía mediante parámetros HTTP (`query`, `body`, `headers`).

Cuando una aplicación construye consultas mediante **concatenación de cadenas de texto** en lugar de **consultas parametrizadas (*Prepared Statements*)**, el motor de base de datos no puede distinguir qué parte escribió el programador y qué parte escribió el atacante.

### 1.1 El Pipeline Interno del Motor SQL (Lexer $\rightarrow$ Parser $\rightarrow$ AST)

Cuando una base de datos (PostgreSQL, MySQL, SQLite, SQL Server) recibe un string SQL, ejecuta internamente cuatro fases:

```mermaid
flowchart LR
    A["Query String<br>(Texto plano)"] --> B["1. Lexer / Tokenizer<br>(Separa palabras clave,<br>comillas y operadores)"]
    B --> C["2. Parser SQL<br>(Construye el Árbol de<br>Sintaxis Abstracta - AST)"]
    C --> D["3. Query Planner<br>(Calcula índices y plan<br>de ejecución)"]
    D --> E["4. Execution Engine<br>(Lee/escribe tablas en disco)"]
```

#### Caso A: Ejecución Normal (Sin Inyección)

Supongamos que el backend ejecuta el siguiente código vulnerable en Python/Node:

```sql
SELECT id, nombre, precio FROM productos WHERE categoria = '$INPUT' AND activo = 1;
```

Si el usuario envía `INPUT = calzado`, la cadena final es:

```sql
SELECT id, nombre, precio FROM productos WHERE categoria = 'calzado' AND activo = 1;
```

El **Árbol de Sintaxis Abstracta (AST)** generado por el motor SQL interpreta `'calzado'` como un único nodo literal de tipo texto:

```
              [SELECT]
                 │
        [WHERE (Operador AND)]
         /                  \
   [categoria = 'calzado']  [activo = 1]
         (Dato Literal)
```

#### Caso B: Ejecución Manipulada (Con Inyección SQL)

Si el usuario envía `INPUT = calzado' OR 1=1 -- `, la cadena concatenada se convierte en:

```sql
SELECT id, nombre, precio FROM productos WHERE categoria = 'calzado' OR 1=1 -- ' AND activo = 1;
```

Lo que ocurre dentro del **Lexer y Parser** de la base de datos es una alteración estructural del AST:

1. La comilla simple `'` **cierra prematuramente** el literal de datos.
2. El texto `OR 1=1` pasa a ser interpretado como **nodos de lógica de control** en el árbol.
3. Los caracteres `-- ` (comentario SQL) **anulan el resto de la consulta original** (`' AND activo = 1`), eliminando la restricción de seguridad del programador.

```
                   [SELECT]
                      │
              [WHERE (Operador OR)]
              /                   \
   [categoria = 'calzado']       [1 = 1]  ---> SIEMPRE VERDADERO
                                          (El resto "-- ' AND activo = 1" es ignorado)
```

> **Conclusión técnica:** Una SQLi exitosa ocurre cuando la entrada del usuario **modifica la topología del Árbol de Sintaxis Abstracta (AST)** de la consulta SQL original.

---

## 2. Taxonomía Técnica de SQLi: Cómo Trabajan las 3 Familias

Para diseñar un detector automático profesional, debemos entender cómo el atacante (o el agente auditor) extrae información según el nivel de visibilidad que devuelve la aplicación web.

```mermaid
flowchart TD
    SQLi["SQL Injection (CWE-89)"]
    SQLi --> InBand["1. In-Band (Clásica)<br>Mismo canal para ataque y respuesta"]
    SQLi --> Blind["2. Inferencial / Blind (Ciega)<br>La BD no muestra datos ni errores"]
    SQLi --> OOB["3. Out-of-Band (OAST)<br>Canal externo DNS / HTTP"]

    InBand --> Error["Error-Based<br>(Fuerza errores de sintaxis<br>para leer mensajes del SGBD)"]
    InBand --> Union["UNION-Based<br>(Anexa un segundo SELECT<br>a la tabla de resultados)"]

    Blind --> Bool["Boolean-Based<br>(Compara diferencias entre<br>respuestas TRUE y FALSE)"]
    Blind --> Time["Time-Based<br>(Mide retardos provocados<br>con SLEEP / pg_sleep)"]
```

| Técnica                | ¿Qué observa el algoritmo?                                                    | Ventaja en Auditoría                                                                                           | Limitación en Entornos Reales                                                             |
| :---------------------- | :------------------------------------------------------------------------------ | :-------------------------------------------------------------------------------------------------------------- | :----------------------------------------------------------------------------------------- |
| **Error-Based**   | Mensajes de error SQL expuestos en el cuerpo HTTP (`500` o texto).            | Muy rápida (1 a 3 peticiones) y revela el motor exacto (ej. PostgreSQL 15).                                    | Falla si la API captura excepciones y devuelve un mensaje genérico (`"Error interno"`). |
| **UNION-Based**   | Datos adicionales devueltos en la misma estructura JSON/HTML.                   | Permite confirmar lectura directa de metadatos (ej. `VERSION()`).                                             | Exige coincidencia exacta de número y tipo de columnas (`ORDER BY N`).                  |
| **Boolean-Based** | Diferencias matemáticas de contenido entre condición `TRUE` y `FALSE`.    | Funciona incluso si **todos los errores están ocultos**.                                                 | Sensible a contenido dinámico (anuncios, timestamps, tokens CSRF).                        |
| **Time-Based**    | Anomalías estadísticas en el tiempo de respuesta del servidor ($\Delta t$). | Último recurso infalible cuando la respuesta HTTP es siempre idéntica (ej. `204 No Content` o login ciego). | Lenta y vulnerable a fluctuaciones (*jitter*) de red si no se valida con doble control.  |

---

## 3. Flujo BPMN del Algoritmo de Verificación SQLi en `sec-agent-engine`

El siguiente diagrama modela con carriles estilo **BPMN 2.0** cómo colaboran internamente los módulos del motor (`Agent ReAct`, `Guardrails`, `Verificador SQLi`, `Motor HTTP/Baseline` y la `Aplicación Objetivo`) durante la auditoría de un parámetro:

```mermaid
flowchart TB
    subgraph Lane_Agent["Módulo 4: Orquestador ReAct & Memoria"]
        Start(["Inicio: Endpoint + Parámetro a auditar"]) --> CheckMem["Consultar Memoria de Sesión<br>(¿BD o WAF ya conocidos?)"]
        CheckMem --> SelectStrat["Seleccionar dialecto y tipo de sonda<br>según tipo de dato (string vs int)"]
        UpdateMem["Actualizar Memoria de Sesión<br>(Registrar SGBD / Hallazgo / Score)"]
        End(["Fin de auditoría del parámetro"])
    end

    subgraph Lane_Guard["Módulo 3: Guardrails Éticos"]
        ValidatePayload{"¿Payload cumple<br>política no destructiva?"}
        BlockPayload["Bloquear envío y notificar<br>al Agente IA"]
    end

    subgraph Lane_Verifier["Módulo 3: Verificador Determinista SQLi"]
        F1["Fase 1: Ejecutar Error-Based<br>(Sondas de ruptura sintáctica)"]
        G1{"¿Firma de error SQL<br>detectada?"}
        F2["Fase 2: Ejecutar Boolean Differential<br>(Pares TRUE vs FALSE)"]
        G2{"¿Similitud TRUE >= 95%<br>y FALSE <= 75%?"}
        F3["Fase 3: Ejecutar Time-Based<br>(SLEEP controlado + Control Negativo)"]
        G3{"¿Retardo estadístico<br>confirmado en 2 rondas?"}
        Score100["Asignar Certeza: 100% CONFIRMED"]
        Score85["Asignar Certeza: 85% HIGH"]
        Score60["Asignar Certeza: 60% MEDIUM"]
        NoVuln["Resultado: No Vulnerable (0%)"]
    end

    subgraph Lane_HTTP["Módulo 2: Motor HTTPX & Baseline"]
        SendReq["Enviar HTTP con Throttling / Jitter<br>y verificar estado WAF (403/429)"]
        CompareBase["Comparar respuesta contra<br>BaselineMetrics guardadas"]
    end

    Start --> CheckMem
    CheckMem --> SelectStrat
    SelectStrat --> ValidatePayload
    ValidatePayload -->|No| BlockPayload --> SelectStrat
    ValidatePayload -->|Sí| F1
    F1 --> SendReq --> CompareBase --> G1
    G1 -->|Sí| Score100 --> UpdateMem
    G1 -->|No| F2
    F2 --> SendReq
    CompareBase --> G2
    G2 -->|Sí| Score85 --> UpdateMem
    G2 -->|No| F3
    F3 --> SendReq
    CompareBase --> G3
    G3 -->|Sí| Score60 --> UpdateMem
    G3 -->|No| NoVuln --> UpdateMem
    UpdateMem --> End
```

---

## 4. Funcionamiento Algorítmico Detallado (Paso a Paso)

El algoritmo implementado en `app/verifiers/sqli_verifier.py` no dispara diccionarios masivos. Trabaja en **4 fases secuenciales ordenadas de menor a mayor costo computacional**, deteniéndose en cuanto logra certificar la vulnerabilidad con alta confianza.

---

### Fase 0: Filtro Léxico de Seguridad (*Guardrails* Éticos)

Antes de que cualquier cadena salga hacia la red, el módulo `guardrails.py` tokeniza el payload candidato y verifica que no contenga instrucciones de modificación o destrucción de datos:

```python
FORBIDDEN_SQL_TOKENS = {
    "DROP", "DELETE", "TRUNCATE", "UPDATE", "INSERT",
    "ALTER", "CREATE", "EXEC", "EXECUTE", "SHUTDOWN", "GRANT", "REVOKE"
}
```

* También verifica que no existan *Stacked Queries* maliciosas (`; DROP`, `; UPDATE`).
* Si el LLM genera por error un payload peligroso, el guardrail lanza una excepción controlada y devuelve el feedback al ciclo ReAct para reformular una prueba inofensiva.

---

### Fase 1: Algoritmo *Error-Based* (Ruptura Controlada de Sintaxis)

#### Mecánica Interna

1. **Selección de Sonda según el tipo del parámetro** (extraído en el Módulo 1 desde OpenAPI):
   * Si es `string`: envía delimitadores de cadena (`'`, `"`, `')`, `\'`).
   * Si es `integer`: envía expresiones aritméticas o delimitadores sin comillas (`1'`, `1/0`, `1-0`, `1 AND abc`).
2. **Evaluación Diferencial del Error:**
   * Se busca coincidencia contra un diccionario compilado de **expresiones regulares por motor de BD** en el cuerpo HTTP de respuesta.
   * **Regla Anti-Falso Positivo:** El algoritmo comprueba que dicha firma de error **no estuviera presente ya en la Línea Base**.

#### Catálogo de Firmas Regex (Ejemplos)

| Motor SGBD                | Patrones Regex de Identificación                                                                    |
| :------------------------ | :--------------------------------------------------------------------------------------------------- |
| **PostgreSQL**      | `pg_query\(\)`, `ERROR:\s+syntax error at or near`, `unterminated quoted string`               |
| **MySQL / MariaDB** | `You have an error in your SQL syntax`, `Warning: mysql_`, `SQLSTATE\[42000\]`                 |
| **SQLite**          | `SQLite/JDBCDriver`, `unrecognized token:`, `near ".*": syntax error`                          |
| **MSSQL**           | `Unclosed quotation mark after the character string`, `Microsoft OLE DB Provider for SQL Server` |
| **Oracle**          | `ORA-01756`, `ORA-00933`, `quoted string not properly terminated`                              |

* **Efecto colateral positivo:** Si dispara un error de PostgreSQL, el verificador guarda `detected_db = "PostgreSQL"` en la **Memoria de Sesión**, acelerando todas las fases posteriores.

---

### Fase 2: Algoritmo *Boolean-Based Differential* (Similitud Estructural)

Cuando la aplicación oculta los mensajes de error (`500` genérico o simplemente ignora la falla devolviendo lista vacía), se ejecuta la comprobación booleana diferencial.

#### El Desafío del Ruido Dinámico

Una página HTML o JSON real suele cambiar entre petición y petición aunque los datos sean iguales (por ejemplo, cambia la hora `"timestamp": "2026-11-30T23:24:01Z"`, un `request_id` UUID o un token CSRF). Si comparamos bytes crudos, fallaríamos.

#### Algoritmo Paso a Paso:

1. **Normalización del Cuerpo (*Noise Stripping*):**

   * Se aplica una limpieza sobre el texto de la Línea Base ($R_{\text{base}}$) y las respuestas de prueba para eliminar campos volátiles (UUIDs, fechas ISO-8601, nonces y hashes de sesión).
   * Si la respuesta es **JSON**, se comparan preferentemente las **claves estructurales** y la cardinalidad de listas (ej. `len(data["items"])`).
   * Si la respuesta es **HTML**, se tokeniza la estructura de etiquetas/texto limpio.
2. **Construcción del Par Lógico Antagónico:**
   Supongamos que el valor benigno original de la Línea Base fue $v_0$ (ej. `laptop` o `10`). Se generan pares adaptados al contexto sintáctico:

   * **Contexto Texto:**
     * $P_{\text{TRUE}} = \text{"laptop' AND '1'='1"}$
     * $P_{\text{FALSE}} = \text{"laptop' AND '1'='2"}$
   * **Contexto Numérico:**
     * $P_{\text{TRUE}} = \text{"10 AND 1=1"}$
     * $P_{\text{FALSE}} = \text{"10 AND 1=2"}$
3. **Cálculo del Coeficiente de Similitud:**
   Usando el algoritmo de Ratcliff/Obershelp (`difflib.SequenceMatcher`) o Similitud de Jaccard sobre los tokens normalizados:

   $$
   S_{\text{TRUE}} = \text{Similitud}(R_{\text{TRUE}}, R_{\text{base}})
   $$

   $$
   S_{\text{FALSE}} = \text{Similitud}(R_{\text{FALSE}}, R_{\text{base}})
   $$
4. **Evaluación de la Invariante Booleana:**

   $$
   \text{Vulnerable} \iff \Big( S_{\text{TRUE}} \ge 0.95 \Big) \;\land\; \Big( S_{\text{FALSE}} \le 0.75 \Big) \;\land\; \Big( \text{Status}(R_{\text{TRUE}}) == \text{Status}(R_{\text{base}}) \Big)
   $$
5. **Doble Verificación de Estabilidad (*Anti-Flaky Check*):**
   Si la invariante se cumple, se repite el par con otros operandos (`AND 7=7` vs `AND 7=8`) para asegurar que el cambio no fue casualidad ni resultado de caché/balanceador de carga. Si vuelve a cumplirse, se certifica con **Certeza HIGH (85%)**.

---

### Fase 3: Algoritmo *Time-Based Blind* (Detección Estadística Temporal)

Algunos endpoints ejecutan consultas SQL pero su respuesta HTTP es **siempre idéntica** sin importar si la condición fue verdadera o falsa (por ejemplo, un formulario de *"Recuperar contraseña"* que siempre responde `200 OK: "Si el correo existe, te enviamos un enlace"`). Aquí entra el algoritmo basado en tiempo.

#### Algoritmo Paso a Paso:

```mermaid
sequenceDiagram
    participant V as Verificador Time-Based
    participant App as API Objetivo
    participant DB as Motor Base de Datos

    Note over V: Baseline calculada: media = 45ms, desv = 8ms
    V->>App: Ronda 1 (Control Positivo): email=' OR pg_sleep(4) --
    App->>DB: Ejecuta consulta con retardo de 4000ms
    DB-->>App: Responde tras 4048ms
    App-->>V: HTTP 200 (t_obs = 4048ms >= umbral)

    V->>App: Ronda 2 (Control Negativo FALSE): email=' AND (CASE WHEN 1=2 THEN pg_sleep(4) ELSE 0 END) --
    App->>DB: Evalúa 1=2 (Falso) -> NO ejecuta sleep
    DB-->>App: Responde inmediatamente
    App-->>V: HTTP 200 (t_ctrl = 49ms ≈ baseline)

    Note over V: Confirmado: El servidor obedece condicionales temporales
```

1. **Caracterización Estadística de la Línea Base:**
   En el Módulo 2 se toman $N \ge 3$ mediciones benignas para obtener:

   * Media de latencia: $\mu_{\text{base}}$
   * Desviación estándar: $\sigma_{\text{base}}$
2. **Cálculo del Umbral de Anomalía:**
   Se define un tiempo de retardo seguro $T_{\text{sleep}}$ (típicamente $4$ o $5$ segundos para no saturar conexiones) y un margen de tolerancia de red $\epsilon = 0.5\text{ s}$:

   $$
   \text{Umbral} = \max\Big( \mu_{\text{base}} + 3\sigma_{\text{base}}, \;\; \mu_{\text{base}} + T_{\text{sleep}} - \epsilon \Big)
   $$
3. **Ejecución del Test Condicional (Control Positivo):**
   Se inyecta una expresión dependiente del dialecto (si la BD no se conoce aún, el ciclo ReAct itera entre las 3 principales):

   * **PostgreSQL:** `' AND (SELECT CASE WHEN (1=1) THEN pg_sleep(4) ELSE pg_sleep(0) END) IS NULL --`
   * **MySQL:** `' AND IF(1=1, SLEEP(4), 0) --`
   * **SQLite:** `' AND (CASE WHEN (1=1) THEN randomblob(500000000) ELSE 1 END) --` *(o función pesada controlada sin escribir en disco)*.
4. **Ejecución del Control Negativo (Obligatorio para Evitar Falsos Positivos):**

   * ¿Qué pasa si justo en ese segundo el servidor sufrió un pico de CPU y tardó 4.2 segundos por pura casualidad?
   * El algoritmo envía inmediatamente la **versión FALSA** (`1=2`).
   * Solo se confirma el hallazgo si:
     * En la prueba `TRUE`: $t_{\text{TRUE}} \ge \text{Umbral}$ (repetido 2 veces).
     * En la prueba `FALSE`: $t_{\text{FALSE}} < \mu_{\text{base}} + 1.0\text{ s}$.

---

### Fase 4: Ponderación de Certeza (*Confidence Scoring*)

Al finalizar el flujo, el verificador consolida la evidencia recolectada en un objeto estructurado:

| Evidencia Recolectada                                                          | Nivel de Certeza    |       Puntaje       | Justificación Técnica                                                |
| :----------------------------------------------------------------------------- | :------------------ | :-----------------: | :--------------------------------------------------------------------- |
| Error SQL explícito nuevo + comprobación booleana o time-based adicional     | **CONFIRMED** |   **100%**   | Doble corroboración empírica de manipulación del AST.               |
| Error de sintaxis SQL inequívoco ausente en el *Baseline*                   | **CONFIRMED** | **95%–100%** | Exposición directa de error del parser SGBD.                          |
| Invariante booleana cumplida en 2 rondas independientes                        | **HIGH**      |    **85%**    | Alteración lógica determinista demostrada sobre la consulta.         |
| Control positivo + control negativo Time-Based válidos                        | **MEDIUM**    | **60%–75%** | Dependiente de canal temporal; verificado mediante doble control.      |
| Anomalía en código `500` genérico sin firma SQL ni confirmación booleana | **LOW**       |    **35%**    | Posible fallo de validación o SQLi no confirmada; requiere revisión. |

---

## 5. El Valor Diferencial de la IA (Módulo 4) sobre el Algoritmo SQLi

En escáneres tradicionales (como `sqlmap`), los algoritmos anteriores se ejecutan de forma **ciega y exhaustiva** (probando cientos de combinaciones de comillas, paréntesis, dialectos y codificaciones por cada parámetro).

En **`sec-agent-engine`**, el **Orquestador ReAct (LLM)** optimiza el algoritmo de tres formas clave:

1. **Priorización Semántica (Guiado por Contexto OpenAPI):**
   * Al leer el YAML, el agente identifica qué parámetros interactúan probablemente con consultas SQL (`q`, `filter`, `sort_by`, `category_id`, `email`) y prioriza su análisis sobre parámetros meramente estéticos (`lang`, `theme`).
2. **Deducción del Contexto Sintáctico:**
   * Si la respuesta de error dice `near "ORDER BY 'nombre'": syntax error`, el LLM comprende que el parámetro se inyecta dentro de una cláusula `ORDER BY` (donde no funciona `AND 1=1`), y en la siguiente iteración invoca la herramienta con una sonda específica para ordenamiento (`(CASE WHEN (1=1) THEN id ELSE precio END)`).
3. **Adaptación ante WAF y Memoria Compartida:**
   * Si el Módulo 2 detecta que un WAF bloquea espacios o la palabra `AND`, el agente muta automáticamente los espacios por comentarios en línea (`/**/`) o saltos de línea codificados (`%0A`), y reutiliza esa regla aprendida para el resto de la auditoría.
