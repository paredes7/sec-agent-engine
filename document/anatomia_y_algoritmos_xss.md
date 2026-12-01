# Anatomía Interna de Cross-Site Scripting (XSS) y Algoritmos de Detección en `sec-agent-engine`

**Documento Técnico de Profundización**  
**Proyecto de Grado:** Agente autónomo de inteligencia artificial para pruebas de seguridad en aplicaciones web basado en OWASP Top 10 (SQLi y XSS) guiado por contexto  
**Estándar de Referencia:** CWE-79 (*Improper Neutralization of Input During Web Page Generation*) / OWASP WSTG  
**Ubicación:** `sec-agent-engine/document/anatomia_y_algoritmos_xss.md`

---

## 1. ¿Qué ocurre realmente "por dentro" en un ataque XSS?

Al igual que SQL Injection ocurre cuando se confunde código SQL con datos en el servidor de base de datos, **Cross-Site Scripting (XSS)** ocurre cuando **se confunden datos del usuario con código ejecutable (HTML/JavaScript) dentro del motor de renderizado del navegador de la víctima**.

Cuando un navegador recibe un documento HTML, ejecuta internamente un pipeline de parseo y ejecución:

```mermaid
flowchart LR
    A["Respuesta HTTP<br>(Bytes HTML + Headers)"] --> B["1. HTML Tokenizer<br>(Detecta etiquetas < >,<br>atributos y texto)"]
    B --> C["2. DOM Tree Builder<br>(Construye nodos Element,<br>Attribute y Text)"]
    C --> D["3. JS Engine (V8)<br>(Compila y ejecuta scripts<br>y manejadores de eventos)"]
    D --> E["4. Render & Layout<br>(Pinta la interfaz final)"]
```

### 1.1 El Árbol DOM Sano vs. El Árbol DOM Inyectado

Supongamos un endpoint de búsqueda que construye el HTML concatenando la entrada del usuario sin codificación de salida (*Output Encoding*):

```python
# Backend vulnerable (ejemplo conceptual)
query = request.args.get("q")
return f"<h1>Resultados para: {query}</h1>"
```

#### Caso A: Entrada Normal (`q=zapatos`)
```html
<h1>Resultados para: zapatos</h1>
```
El **Tokenizer HTML** crea un único nodo de texto plano inofensivo dentro de `<h1>`:
```
[Element: h1]
   └── [TextNode: "Resultados para: zapatos"]
```

#### Caso B: Entrada Inyectada (`q=<img src=x onerror=alert(1)>`)
```html
<h1>Resultados para: <img src=x onerror=alert(1)></h1>
```
El **Tokenizer HTML** interpreta los símbolos `<` y `>` como **delimitadores de estructura DOM**, alterando la topología del árbol y creando un nodo ejecutable:
```
[Element: h1]
   ├── [TextNode: "Resultados para: "]
   └── [Element: img]
          ├── [Attr: src="x"]  ---> Falla al cargar imagen "x"
          └── [Event: onerror="alert(1)"] ---> Dispara ejecución en motor JS V8
```

> **Conclusión técnica:** Un XSS exitoso ocurre cuando la entrada del usuario **rompe el contexto sintáctico actual del documento** (texto, atributo, string JS o URL) e induce al navegador a crear nodos ejecutables o código JavaScript arbitrario.

---

## 2. Taxonomía Técnica de XSS (Con Ejemplos Paso a Paso)

Dependiendo de dónde se almacena el payload y quién ejecuta el código malicioso, existen **tres familias de XSS**:

```mermaid
flowchart TD
    XSS["Cross-Site Scripting (CWE-79)"]
    XSS --> R["1. Reflected XSS (Tipo I)<br>El payload viaja en la petición<br>y rebota inmediatamente en la respuesta"]
    XSS --> S["2. Stored XSS (Tipo II)<br>El payload se guarda en BD<br>y afecta a todo usuario que visite la vista"]
    XSS --> D["3. DOM-Based XSS (Tipo 0)<br>El servidor no refleja nada;<br>el JS del navegador lee un Source<br>y escribe en un Sink inseguro"]
```

### 2.1 Reflected XSS (No Persistente)
* **Cómo trabaja:** El servidor recibe un parámetro HTTP (`GET` o `POST`) y lo imprime de vuelta en la respuesta HTML inmediata sin sanitizar ni escapar.
* **Ejemplo real:**
  ```http
  GET /api/search?q=<svg/onload=alert(1)> HTTP/1.1
  Host: tienda.ejemplo.com
  ```
  **Respuesta del servidor:**
  ```html
  HTTP/1.1 200 OK
  Content-Type: text/html; charset=utf-8

  <div class="alert">No se encontraron productos para: <svg/onload=alert(1)></div>
  ```
  El navegador de quien abra ese enlace ejecuta `alert(1)` automáticamente al cargar el `<svg>`.

### 2.2 Stored XSS (Persistente)
* **Cómo trabaja:** Es la variante de mayor criticidad. El atacante envía un payload mediante una petición de escritura (`POST` / `PUT`) que el backend guarda en la base de datos. Cada vez que otro usuario (o un administrador en el panel de control) abre un endpoint `GET` que renderiza ese registro, el script se ejecuta en su sesión.
* **Ejemplo real (Flujo en 2 pasos):**
  1. **Paso 1 (Inyección y almacenamiento):**
     ```http
     POST /api/v1/tickets HTTP/1.1
     Content-Type: application/json

     {
       "asunto": "Error en factura",
       "comentario": "Adjunto detalle <img src=x onerror=window.__secAgentXSS()>"
     }
     ```
  2. **Paso 2 (Detonación al consultar):** Un administrador abre `GET /admin/tickets/42`. El panel renderiza el HTML con el comentario guardado y ejecuta el script con los privilegios del administrador.

### 2.3 DOM-Based XSS (Del Lado del Cliente)
* **Cómo trabaja:** El código HTML que entrega el servidor está **100% limpio** (por eso los escáneres que solo miran respuestas HTTP nunca lo detectan). La vulnerabilidad reside en el propio código JavaScript de la aplicación web, que lee datos controlables por el usuario (**Source**) y los inserta en funciones peligrosas que interpretan HTML/JS (**Sink**).
* **Ejemplo real:**
  ```javascript
  // Código JavaScript en el frontend (app.js)
  const params = new URLSearchParams(window.location.search);
  const tab = params.get("tab"); // SOURCE controlado por el atacante

  // SINK peligroso: innerHTML interpreta etiquetas HTML/eventos
  document.getElementById("titulo-pestana").innerHTML = "Sección: " + tab;
  ```
  Si el usuario visita `https://app.ejemplo.com/perfil?tab=<img src=x onerror=alert(1)>`, el servidor devuelve exactamente el mismo archivo estático limpio, pero en el navegador `innerHTML` parsea la etiqueta `<img>` y detona el XSS.
  *(Nota: Con `innerHTML`, las etiquetas `<script>...</script>` modernas no se ejecutan por especificación HTML5, pero los manejadores de eventos como `<img src=x onerror=...>` o `<svg onload=...>` SÍ se ejecutan).*

### 2.4 Tabla Comparativa de las 3 Familias

| Atributo | Reflected XSS | Stored XSS | DOM-Based XSS |
| :--- | :--- | :--- | :--- |
| **¿Se guarda en BD?** | No | Sí | No (salvo combinación Stored-DOM) |
| **¿Aparece el payload en el HTTP Response?** | Sí | Sí (en otro endpoint `GET`) | **No** (solo se ve en el DOM final) |
| **Detección por Regex HTTP simple** | Parcial (muchos falsos positivos) | Muy difícil sin grafo de rutas | **Imposible** (requiere navegador real) |
| **Necesita Playwright / Headless** | Recomendado para 0% falsos positivos | Obligatorio | **Indispensable** |

---

## 3. Los 5 Contextos de Inyección XSS (Ejemplos Prácticos)

Un escáner ingenuo siempre envía `<script>alert(1)</script>` y falla en el 80% de aplicaciones modernas. Un agente profesional primero identifica **en qué posición sintáctica del documento aterrizó el dato**, porque cada contexto exige una técnica de escape distinta:

### Contexto 1: Cuerpo HTML (*HTML Body*)
La entrada cae entre etiquetas normales (`<div>`, `<p>`, `<span>`).
* **HTML resultante con canario `TEST`:**
  ```html
  <p>Bienvenido, TEST</p>
  ```
* **Qué caracteres necesita libres:** `<` y `>`.
* **Payload efectivo:**
  ```html
  <svg onload=alert('xss')>
  ```

### Contexto 2: Atributo HTML (*HTML Attribute*)
La entrada cae dentro de un atributo de una etiqueta (`value`, `title`, `placeholder`, `class`). Aquí **`<` y `>` pueden estar bloqueados o filtrados**, y aun así **es 100% vulnerable**.
* **HTML resultante con canario `TEST`:**
  ```html
  <input type="text" name="ciudad" value="TEST">
  ```
* **Qué caracteres necesita libres:** Solo las comillas del atributo (`"` o `'`). No necesita `<` ni `>`.
* **Payload efectivo (rompe el atributo e inyecta evento automático):**
  ```text
  " autofocus onfocus="alert('xss')" x="
  ```
* **HTML resultante tras la inyección:**
  ```html
  <input type="text" name="ciudad" value="" autofocus onfocus="alert('xss')" x="">
  ```
  El navegador enfoca automáticamente el input al cargar la página y ejecuta `alert('xss')` sin requerir interacción del usuario.

### Contexto 3: Bloque JavaScript Inline (*Script Context*)
La entrada cae directamente dentro de una variable JavaScript definida en el HTML.
* **HTML resultante con canario `TEST`:**
  ```html
  <script>
      const currentCategory = "TEST";
      loadCatalog(currentCategory);
  </script>
  ```
* **Qué caracteres necesita libres:** `"` y `;` (o `</script>`).
* **Payload efectivo:**
  ```text
  "; alert('xss'); //
  ```
* **JavaScript resultante:**
  ```javascript
  const currentCategory = ""; alert('xss'); //";
  ```
  Las comillas cierran la variable, `;` termina la sentencia, `alert('xss')` se ejecuta y `//` comenta la comilla sobrante para evitar error de sintaxis.

### Contexto 4: Atributo de URL (`href`, `src`, `action`)
La entrada cae en el destino de un enlace o redirección. Aquí **no hace falta romper comillas ni inyectar `<` `>`**.
* **HTML resultante con canario `TEST`:**
  ```html
  <a href="TEST">Ir a tu sitio web</a>
  ```
* **Payload efectivo (pseudo-protocolo):**
  ```text
  javascript:alert(document.domain)
  ```
* **HTML resultante:**
  ```html
  <a href="javascript:alert(document.domain)">Ir a tu sitio web</a>
  ```
  Al hacer clic sobre el enlace, el navegador evalúa el código JavaScript en el origen de la aplicación.

### Contexto 5: API JSON consumida por SPA (React / Vue / Angular)
Las APIs modernas no devuelven HTML, devuelven JSON. Si el frontend React usa `dangerouslySetInnerHTML` o Vue usa `v-html` con ese campo, la API actúa como vector de transporte.
* **Respuesta JSON de la API (`Content-Type: application/json`):**
  ```json
  {
    "user": "jhoel",
    "bio": "<img src=x onerror=alert(1)>"
  }
  ```
* **Nota clave:** Si la API solo se consulta directamente con `Content-Type: application/json`, el navegador **no ejecuta** el HTML del JSON. Solo existe XSS real si una vista HTML o SPA lo renderiza en el DOM sin sanitizar (o si la API responde erróneamente con `Content-Type: text/html`). **Playwright distingue esto automáticamente.**

---

## 4. Flujo BPMN del Algoritmo de Verificación XSS en `sec-agent-engine`

El siguiente diagrama modela con carriles estilo **BPMN 2.0** la colaboración entre el **Orquestador ReAct**, los **Guardrails Éticos**, el **Verificador XSS + Playwright** y el **Motor HTTPX/Baseline**:

```mermaid
flowchart TB
    subgraph Lane_Agent["Módulo 4: Orquestador ReAct & Memoria"]
        Start(["Inicio: Endpoint + Parámetro"]) --> CheckGraph["Consultar Grafo (Módulo 1):<br>¿Es endpoint directo o POST->GET (Stored)?"]
        CheckGraph --> AskLLM["LLM selecciona payload adaptado<br>al contexto sintáctico y WAF"]
        SaveMem["Registrar hallazgo / reglas CSP<br>en Memoria de Sesión"]
        End(["Fin de auditoría XSS"])
    end

    subgraph Lane_Guard["Módulo 3: Guardrails Éticos"]
        CheckSafe{"¿Payload benigno?<br>(Sin exfiltración externa<br>ni redirección maliciosa)"}
        RejectSafe["Rechazar payload y<br>pedir marcador seguro"]
    end

    subgraph Lane_XSS["Módulo 3: Verificador XSS & Context Analyzer"]
        F1["Fase 1: Sonda Canario<br>(ej. secagnt7f3a) + Caracteres < > ' &quot; /"]
        G1{"¿Se refleja el canario<br>o es ruta Stored/DOM?"}
        AnalyzeCtx["Analizar contexto del reflejo<br>(HTML Body / Atributo / Script / URL)<br>y caracteres sin escapar"]
        G2{"¿Sobreviven caracteres<br>necesarios para ese contexto?"}
        F3["Fase 3: Verificación Real en Playwright<br>(Chromium Headless + Hooks V8/DOM)"]
        G3{"¿Se disparó el trigger<br>en el motor V8 (sin bloqueo CSP)?"}
        Score100["Asignar Certeza: 100% CONFIRMED<br>(0% Falsos Positivos)"]
        ScoreLow["Descartar o marcar LOW (0%-30%)<br>(Ej. JSON seguro o CSP bloqueante)"]
    end

    subgraph Lane_HTTP["Módulo 2: Motor HTTPX & Baseline"]
        SendProbe["Enviar petición HTTPX<br>con control de WAF / Jitter"]
        CheckHeaders["Inspeccionar Content-Type<br>y Content-Security-Policy (CSP)"]
    end

    Start --> CheckGraph --> F1 --> SendProbe --> CheckHeaders --> G1
    G1 -->|No refleja y no es DOM/Stored| ScoreLow --> SaveMem
    G1 -->|Sí refleja / Posible DOM| AnalyzeCtx --> G2
    G2 -->|Caracteres escapados ej. &amp;lt;| ScoreLow
    G2 -->|Sí sobreviven| AskLLM --> CheckSafe
    CheckSafe -->|No| RejectSafe --> AskLLM
    CheckSafe -->|Sí| F3 --> G3
    G3 -->|Sí ejecutó| Score100 --> SaveMem
    G3 -->|No ejecutó / CSP bloqueó| ScoreLow --> SaveMem
    SaveMem --> End
```

---

## 5. Funcionamiento Algorítmico Detallado (Paso a Paso)

El algoritmo implementado en `app/verifiers/xss_verifier.py` combina **análisis sintáctico rápido (HTTP)** con **comprobación dinámica en navegador real (Playwright)**. Así evita levantar Chromium innecesariamente en endpoints que no reflejan nada, logrando velocidad sin sacrificar precisión.

---

### Fase 0: Guardrails Éticos Ofensivos (*Safe Benign Triggers*)

Para auditar aplicaciones de forma profesional y ética (especialmente en pruebas de **Stored XSS**, donde un payload queda guardado en la BD), el módulo `guardrails.py` bloquea cualquier carga que intente:
* Enviar cookies o `localStorage` a dominios externos (`fetch(`, `XMLHttpRequest`, `navigator.sendBeacon`, `document.location=`).
* Cargar scripts remotos (`<script src="http...">`).
* Modificar masivamente el DOM o minar recursos.

**Política de `sec-agent-engine`:** Solo se autorizan marcadores de ejecución locales inofensivos con un UUID de rastreo:
* `alert('sec-agent-<id>')`
* `window.__sec_agent_xss('<id>')`

---

### Fase 1: Sondeo por Canarios (*Canary Probing*) y Clasificación de Contexto

En lugar de lanzar 50 payloads XSS directamente (lo cual activa inmediatamente cualquier WAF), el algoritmo envía **2 sondas ligeras**:

#### Sonda 1A: Canario Alfanumérico Puro
* **Payload:** `secagnt9f2b`
* **Objetivo:** Saber exactamente en qué partes del HTML/JSON aparece nuestra entrada y si el endpoint simplemente ignora o valida el dato (ej. si el campo espera un `integer`, devolverá `422 Unprocessable Entity`).

#### Sonda 1B: Sonda de Supervivencia de Caracteres
* **Payload:** `secagnt<>"'()/:`
* **Objetivo:** Observar cómo transforma el backend cada carácter especial en la respuesta HTTP.

#### Ejemplo Práctico de Matriz de Supervivencia:
Supongamos que enviamos `secagnt<>"'()/:` y analizamos el HTML devuelto:

| Respuesta del Servidor al Canario | Análisis Automático del Algoritmo | Decisión |
| :--- | :--- | :--- |
| `Hola secagnt&lt;&gt;&quot;&#x27;()/:` | `<`, `>`, `"`, `'` fueron correctamente escapados a entidades HTML. | **Seguro en Body/Atributo.** No desperdicia ciclos en Playwright. |
| `Hola secagnt<>"'()/:` | Ningún carácter fue escapado dentro de HTML Body (`text/html`). | **Alto riesgo (Body Context).** Pasa a Fase 2 y 3 con `<svg onload=...>`. |
| `<input value="secagnt&lt;&gt;"'()/:">` | `<` y `>` fueron filtrados/escapados, **pero `"` sobrevivió intacta** dentro de un atributo entre comillas dobles. | **Explotable en Atributo.** El algoritmo ordena probar `" autofocus onfocus=...` |
| `{"msg": "secagnt<>\"'()/:"}` (`application/json`) | Es JSON puro y la cabecera es `Content-Type: application/json`. | **No ejecutable directamente** salvo que exista vista SPA consumidora. |

---

### Fase 2: Selección Contextual y Manejo de Stored XSS

Con base en el contexto detectado en la Fase 1, el verificador (asistido por el Módulo 4) selecciona el vector mínimo necesario:

| Contexto Detectado | Payload Mínimo Seleccionado | Por qué funciona |
| :--- | :--- | :--- |
| **HTML Body** | `<svg onload="window.__sec_agent_xss('id')">` o `<img src=x onerror="alert('id')">` | No depende de etiquetas `<script>` (que suelen bloquearse en `innerHTML` o WAFs básicos). |
| **Atributo comilla doble** | `" autofocus onfocus="alert('id')" x="` | Escapa del atributo `value="..."` sin necesitar `<` ni `>`. |
| **Atributo comilla simple** | `' autofocus onfocus='alert("id")' x='` | Escapa del atributo `value='...'`. |
| **String JS comilla doble** | `";alert('id');//` | Cierra la variable JS y ejecuta código inline. |
| **Atributo `href` / `src`** | `javascript:alert('id')` | Activa el intérprete JS mediante esquema URI. |

#### Manejo de Stored XSS mediante Grafo de Dependencias (Módulo 1)
Si el endpoint auditado es un método de escritura (`POST /api/comments`, `PUT /api/profile`), el algoritmo **no espera ver el reflejo en la respuesta del `POST`** (que suele devolver solo `201 Created`).
1. Consulta en el **Grafo de Estado (Módulo 1)** cuál es el endpoint de lectura asociado (`GET /api/comments` o `GET /api/profile`).
2. Envía el payload al `POST` y luego navega con **Playwright** hacia la ruta `GET` correspondiente para verificar si el payload almacenado detona en el navegador.

---

### Fase 3: Verificación Dinámica en Navegador Headless (`Playwright`)

Esta fase es la que **elimina los falsos positivos al 100%** y captura los **DOM-Based XSS**.

```mermaid
sequenceDiagram
    participant Verifier as XSS Verifier
    participant PW as Playwright (Chromium Headless)
    participant Target as App Web Objetivo

    Verifier->>PW: Crear BrowserContext aislado
    Verifier->>PW: add_init_script("window.__sec_agent_xss = (id) => ...")
    Verifier->>PW: Registrar listener page.on("dialog")
    PW->>Target: Navegar a URL con payload (ej. ?q=<img src=x onerror=...>)
    Target-->>PW: Devuelve HTML + Headers (ej. CSP) + JS
    Note over PW: Motor Blink parsea DOM y V8 evalúa scripts/eventos
    alt El payload logra ejecutarse en V8
        PW-->>Verifier: Evento capturado: dialog.message == "sec-agent-9f2b"
        Verifier->>Verifier: Confirmar XSS (100% CONFIRMED)
    else Bloqueado por CSP, texto plano, comentario HTML o <textarea>
        PW-->>Verifier: Ningún evento disparado tras timeout (2000ms)
        Verifier->>Verifier: Inspeccionar consola por errores de CSP -> Descartar Falso Positivo
    end
```

#### ¿Cómo detecta la ejecución real en Python + Playwright?
Conceptualmente, el verificador implementa un circuito de escucha asíncrono:

```python
triggered = False
trigger_evidence = ""

async def handle_dialog(dialog):
    nonlocal triggered, trigger_evidence
    if "sec-agent-" in dialog.message:
        triggered = True
        trigger_evidence = f"JS Dialog ejecutado: {dialog.message}"
    await dialog.dismiss()

page.on("dialog", handle_dialog)

# También exponemos una función testigo silenciosa para casos donde alert() esté bloqueado
await page.expose_function("__sec_agent_trigger", lambda token: mark_triggered(token))
```

#### Casos donde los escáneres clásicos dan Falso Positivo y Playwright los descarta:
1. **Reflexión dentro de `<textarea>` o `<title>`:**
   ```html
   <textarea>Hola <script>alert(1)</script></textarea>
   ```
   Un analizador por texto cree que hay XSS porque `<script>alert(1)</script>` apareció intacto. **Playwright comprueba que dentro de `<textarea>` el navegador lo trata como texto plano y nunca se ejecuta.**
2. **Reflexión bloqueada por Content-Security-Policy (CSP):**
   El servidor devuelve `<script>alert(1)</script>` sin escapar, pero incluye la cabecera HTTP:
   `Content-Security-Policy: default-src 'self'; script-src 'self'`
   El navegador Chromium **bloquea la ejecución inline** y emite una violación de política en consola. Playwright observa que no hubo ejecución y reporta el hallazgo como mitigado por CSP en lugar de declararlo explotable.
3. **API con `Content-Type: application/json` + `X-Content-Type-Options: nosniff`:**
   El navegador renderiza el JSON como texto estructurado sin activar el parser HTML.

---

### Fase 4: Matriz de Certeza (*Confidence Scoring*) para XSS

| Evidencia Observada | Nivel de Certeza | Puntaje | Interpretación |
| :--- | :--- | :---: | :--- |
| Función testigo / `dialog` ejecutado en el motor V8 de **Playwright** | **CONFIRMED** | **100%** | Explotación real comprobada en navegador; **cero falsos positivos**. |
| Reflexión literal de etiqueta/evento peligroso en `text/html` sin CSP restrictivo (sin confirmación interactiva de clic) | **HIGH** | **85%** | Vector en contexto `href="javascript:..."` o evento que requiere clic humano (`onclick`). |
| Reflexión en respuesta JSON sin `nosniff` o sanitización parcial ambigua | **MEDIUM** | **55%** | Potencial vector si un cliente SPA lo inyecta en `innerHTML` / `v-html`. |
| Reflexión dentro de `application/json` puro o bloqueado activamente por cabecera CSP estricta | **LOW / INFO** | **20%** | Riesgo latente de higiene de datos, pero **no explotable directamente** en navegador moderno. |

---

## 6. Ejemplos Completos End-to-End (Casos de Estudio)

### Ejemplo 1: Reflected XSS Exitoso en Endpoint de Búsqueda

* **Endpoint del Contrato OpenAPI (Módulo 1):**
  `GET /api/products/search?q={string}`
* **Paso 1 (Sonda Canario):**
  `GET /api/products/search?q=secagnt<>"'()`
* **Respuesta HTTP:**
  `Content-Type: text/html` $\rightarrow$ `<span>Mostrando resultados para: secagnt<>"'()</span>`
* **Análisis de Contexto:** Cayó en **HTML Body** con `<` y `>` intactos.
* **Paso 2 (Confirmación Playwright):**
  Navega a `/api/products/search?q=<img src=x onerror=alert('sec-agent-a1b2')>`
* **Resultado:** Chromium dispara `page.on("dialog")` con mensaje `"sec-agent-a1b2"`.
* **Salida en el Reporte (Módulo 5):**
  * **Vulnerabilidad:** `Reflected Cross-Site Scripting (CWE-79)`
  * **Severidad:** `HIGH (CVSS 6.1)`
  * **Certeza:** `CONFIRMED (100%)`
  * **Remediación:** Aplicar *Context-Aware Output Encoding* (convertir `<` $\rightarrow$ `&lt;`, `>` $\rightarrow$ `&gt;`, `"` $\rightarrow$ `&quot;`) o usar un motor de plantillas con auto-escape activado.

---

### Ejemplo 2: Evasión Inteligente en Atributo HTML (Cuando `<` y `>` están bloqueados)

* **Situación:** El desarrollador implementó un filtro ingenuo en el backend: `input.replace("<", "").replace(">", "")`.
* **Endpoint:** `GET /profile/edit?username=...`
* **Paso 1 (Sonda Canario):** `secagnt<>"'`
* **Respuesta HTTP:** `<input name="username" value="secagnt"' ">`
* **Qué haría un escáner tradicional:** Intentaría `<script>alert(1)</script>`, el backend lo convertiría en `scriptalert(1)/script`, y el escáner diría *"No vulnerable"*. (**Falso Negativo**).
* **Qué hace `sec-agent-engine` (Módulo 3 + IA):**
  1. El analizador detecta que el canario cayó **dentro de `value="..."`** y que **`"` sobrevivió sin escapar**.
  2. El LLM comprende que no necesita `<` ni `>` para salir del atributo.
  3. Genera el payload contextual: `" autofocus onfocus="alert('sec-agent-c3d4')" x="`
  4. Playwright abre la URL, el `autofocus` activa `onfocus` al instante y el evento `dialog` confirma el **XSS al 100%**.

---

### Ejemplo 3: Falso Positivo Descartado Automáticamente (API REST Segura)

* **Situación:** Endpoint REST moderno en JSON que devuelve el texto tal como llegó.
* **Endpoint:** `POST /api/v1/echo` con body `{"text": "<script>alert(1)</script>"}`
* **Respuesta HTTP:**
  ```http
  HTTP/1.1 200 OK
  Content-Type: application/json; charset=utf-8
  X-Content-Type-Options: nosniff

  {"echo": "<script>alert(1)</script>"}
  ```
* **Qué haría un escáner por Regex:** Vería `<script>alert(1)</script>` en la respuesta y gritaría *"¡XSS Crítico!"*. (**Falso Positivo**).
* **Qué hace `sec-agent-engine`:**
  1. Módulo 2 registra `Content-Type: application/json` y `X-Content-Type-Options: nosniff`.
  2. Al verificar en contexto de navegador (Playwright), el motor V8 **no ejecuta ningún script** porque el MIME type es JSON estricto.
  3. Se descarta como XSS directo (0% falso positivo), dejando solo una nota informativa si el frontend SPA lo consume de manera insegura.

---

### Ejemplo 4: DOM-Based XSS Puro (Invisible para el Servidor)

* **Situación:** Una Single Page Application tiene una ruta `/dashboard#welcome=USER` donde un script cliente ejecuta:
  ```javascript
  const msg = decodeURIComponent(location.hash.split("welcome=")[1]);
  document.querySelector("#banner").innerHTML = msg;
  ```
* **Por qué es invisible en HTTP:** Todo lo que va después del `#` (*URL fragment*) **ni siquiera viaja en la petición HTTP al servidor**.
* **Cómo lo detecta `sec-agent-engine`:**
  El agente envía a Playwright la URL completa con el fragmento `#welcome=<img src=x onerror=alert('sec-agent-dom1')>`. Al cargarse la página en Chromium, el JavaScript cliente lee `location.hash`, lo inyecta en `.innerHTML`, la imagen falla y el evento `dialog` salta inmediatamente en Playwright, confirmando el **DOM-Based XSS al 100%**.
