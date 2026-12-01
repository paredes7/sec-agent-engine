# Guía Comparativa de Estilos Arquitectónicos de Software y Justificación de Diseño

**Documento Técnico y Metodológico**  
**Proyecto de Grado:** Agente autónomo de inteligencia artificial para pruebas de seguridad en aplicaciones web basado en OWASP Top 10 (SQLi y XSS) guiado por contexto  
**Carrera:** Ingeniería de Sistemas — Facultad de Ciencias y Tecnología (UMSS)  
**Ubicación:** `sec-agent-engine/document/guia_estilos_arquitectura_software.md`  

---

## 1. Introducción a la Arquitectura de Software

En la disciplina de la Ingeniería de Software, la **arquitectura** define la estructura organizativa de un sistema: sus componentes de cómputo, las propiedades externamente visibles de dichos componentes y las relaciones entre ellos. 

Elegir una arquitectura no es una decisión estética; es el factor determinante que condiciona los atributos de calidad del sistema (**escalabilidad, resiliencia, mantenibilidad, latencia y tolerancia a fallos**).

A continuación se analizan en profundidad los **seis estilos arquitectónicos fundamentales**, detallando su funcionamiento, escenarios reales de aplicación, pros, contras, stacks tecnológicos recomendados y la justificación formal del modelo adoptado para el proyecto **`sec-agent`**.

---

## 2. Análisis Exhaustivo de Estilos Arquitectónicos

```
                              PANORAMA DE ESTILOS ARQUITECTÓNICOS
 ┌────────────────────────────────────────────────────────────────────────────────────────┐
 │ 1. Monolito Centralizado        │ 2. Monolito Modular           │ 3. Arquitectura Hexagonal│
 │ [UI + Lógica + BD en 1 bloque]  │ [1 despliegue, módulos puros] │ [Dominio aislado de I/O] │
 ├─────────────────────────────────┼───────────────────────────────┼──────────────────────────┤
 │ 4. Microservicios Síncronos     │ 5. Basada en Eventos (EDA)    │ 6. Serverless (FaaS)     │
 │ [Servicios por HTTP/gRPC]       │ [Colas asíncronas y brokers]  │ [Funciones efímeras]     │
 └────────────────────────────────────────────────────────────────────────────────────────┘
```

---

### 1. Arquitectura Monolítica Centralizada

#### 1.1 Concepto
Es el patrón tradicional en el cual **todas las capas funcionales del software (interfaz de usuario, lógica de negocio, acceso a datos y tareas en segundo plano) se empaquetan y ejecutan dentro de una única unidad de despliegue o binario**.

```
┌──────────────────────────────────────────────────┐
│             MONOLITO CENTRALIZADO                │
│  [ Capa Web / UI ]                               │
│         │                                        │
│  [ Lógica de Negocio y Reglas ]                  │
│         │                                        │
│  [ Capa de Acceso a Datos (ORM/SQL) ]            │
└─────────────────────────┬────────────────────────┘
                          │
                          ▼
                 [ Base de Datos Única ]
```

#### 1.2 ¿En qué tipos de software y ambientes se usa?
* **Productos Mínimos Viables (MVP) y Startups:** Cuando la prioridad absoluta es validar una idea en el mercado en semanas.
* **Sistemas de gestión interna (ERP/CRM pequeños):** Empresas con tráfico predecible y equipos de desarrollo reducidos (1 a 4 desarrolladores).
* **Aplicaciones tradicionales basadas en servidor:** Sitios de comercio electrónico estándar, blogs, plataformas CMS (WordPress, Drupal).

#### 1.3 Ventajas
* **Simplicidad de despliegue:** Un único archivo compilado (`.jar`, binario o contenedor Docker) se sube al servidor.
* **Baja latencia interna:** Las llamadas entre módulos son llamadas a funciones en memoria RAM ($\approx$ nanosegundos), sin sobrecarga de red.
* **Transacciones ACID nativas:** Manejo directo de consistencia de base de datos sin necesidad de patrones distribuidos complejos (como Two-Phase Commit o Sagas).
* **Fácil depuración y testing:** Es trivial colocar un punto de interrupción (*breakpoint*) y trazar el flujo completo del sistema en un IDE local.

#### 1.4 Desventajas
* **Acoplamiento tecnológico rígido:** Todo el sistema queda atado a un único lenguaje de programación.
* **Escalabilidad de "todo o nada":** Si un componente específico consume mucha CPU (como un motor de IA o renderizado de video), se debe duplicar el monolito completo, desperdiciando memoria RAM y recursos.
* **Riesgo de punto único de falla (SPOF):** Un *memory leak* o error no capturado en un módulo secundario puede tumbar la aplicación completa.
* **Deuda técnica:** Conforme crece el equipo, los límites entre módulos tienden a difuminarse (*código espagueti*).

#### 1.5 Frameworks y Tecnologías Recomendadas
* **Python:** Django.
* **Ruby:** Ruby on Rails.
* **PHP:** Laravel, Symfony.
* **C# / .NET:** ASP.NET Core MVC.
* **Java:** Spring Boot (en modo monolito con Thymeleaf).

---

### 2. Arquitectura de Monolito Modular

#### 2.1 Concepto
Mantiene una **única unidad de despliegue físico**, pero impone por diseño **límites lógicos de dominio estrictos (*bounded contexts*)** en el código fuente. Ningún módulo puede acceder directamente a los datos o métodos privados de otro módulo; solo pueden comunicarse mediante interfaces públicas bien tipadas.

```
┌────────────────────────────────────────────────────────┐
│                   MONOLITO MODULAR                     │
│  ┌────────────────┐ ┌────────────────┐ ┌─────────────┐ │
│  │ Módulo Auth    │ │ Módulo Facturas│ │ Módulo Audit│ │
│  └───────┬────────┘ └───────┬────────┘ └──────┬──────┘ │
│          │ Interfaces       │ Públicas        │        │
│          └──────────────────┼─────────────────┘        │
│                             │                          │
│                     [ Core / Bus Local ]               │
└──────────────────────────────┬─────────────────────────┘
                               │
                               ▼
                      [ Base de Datos ]
```

#### 2.2 ¿En qué tipos de software y ambientes se usa?
* **Sistemas empresariales medianos a grandes con un solo equipo:** Empresas que necesitan orden y modularidad pero no quieren pagar el alto costo de infraestructura y devops de los microservicios.
* **Fase previa a microservicios:** Proyectos que planean dividirse en microservicios a futuro, pero inician ordenados para separar dominios sin dolor.

#### 2.3 Ventajas
* **Límites de dominio claros:** Evita el acoplamiento cruzado de código.
* **Cero latencia de red:** Comunicación intra-proceso en memoria.
* **Facilidad de refactorización:** Cambiar contratos entre módulos se verifica en tiempo de compilación.
* **Operación y CI/CD sencillos:** Un solo pipeline de despliegue.

#### 2.4 Desventajas
* **Aún atado a un único lenguaje:** No permite elegir el mejor lenguaje por especialidad (ej. no permite usar NestJS para la web y Python para la IA de forma nativa).
* **Escalabilidad atada al proceso único:** Todo escala junto en el mismo servidor.

#### 2.5 Frameworks y Tecnologías Recomendadas
* **TypeScript / Node.js:** NestJS (utilizando módulos con `@Module({ providers, exports })` estrictos).
* **Java / Kotlin:** Spring Boot con arquitectura de multi-módulos Gradle/Maven o librerías como *Spring Modulith*.
* **C# / .NET:** Soluciones estructuradas por proyectos de biblioteca de clases (*Clean Architecture Solution*).

---

### 3. Arquitectura Hexagonal / Puertos y Adaptadores (Clean / Onion)

#### 3.1 Concepto
Propuesta por Alistair Cockburn, establece que **el núcleo de negocio (Dominio y Casos de Uso) debe estar completamente desacoplado de los detalles técnicos externos (frameworks web, bases de datos, librerías de terceros o interfaces de usuario)**. El dominio interactúa con el mundo exterior mediante **Puertos** (interfaces) que son implementados por **Adaptadores**.

```
┌──────────────────────────────────────────────────────────────┐
│                    ADAPTADORES PRIMARIOS                     │
│             (Controlador REST, Consola CLI, WebSockets)      │
├──────────────────────────────────────────────────────────────┤
│                            PUERTOS                           │
│        (Interfaces: ScannerPort, DatabasePort, LLMPort)      │
├──────────────────────────────────────────────────────────────┤
│                       NÚCLEO DE DOMINIO                      │
│            • Entidades de Negocio (Pydantic / Clases)        │
│            • Reglas de Validación y Casos de Uso             │
│            • Algoritmos de Detección Puros                   │
├──────────────────────────────────────────────────────────────┤
│                   ADAPTADORES SECUNDARIOS                    │
│           (Cliente HTTPX, Playwright, API Gemini, Redis)     │
└──────────────────────────────────────────────────────────────┘
```

#### 3.2 ¿En qué tipos de software y ambientes se usa?
* **Motores analíticos, motores de reglas y agentes de IA:** Sistemas con algoritmos complejos que no deben depender de si los datos vienen de una API web o de un archivo local.
* **Software que cambia de proveedores externos con frecuencia:** Aplicaciones que hoy usan OpenAI y mañana Gemini, o que hoy usan MySQL y mañana PostgreSQL.
* **Núcleo interno de un microservicio individual.**

#### 3.3 Ventajas
* **Independencia absoluta de frameworks:** Si FastAPI o NestJS quedan obsoletos, el 90% del código de negocio permanece intacto.
* **Testabilidad inigualable:** Se pueden hacer pruebas unitarias del 100% de la lógica de negocio sin levantar servidores web ni bases de datos reales, inyectando adaptadores de prueba (*mocks/fakes*).
* **Alta mantenibilidad a largo plazo.**

#### 3.4 Desventajas
* **Verbosidad inicial:** Requiere escribir interfaces, mapeadores y adaptadores para cada interacción externa.
* **Curva de aprendizaje:** Desarrolladores novatos suelen confundirse al no poder instanciar librerías externas directamente en la lógica.

#### 3.5 Frameworks y Tecnologías Recomendadas
* Es un **patrón de diseño de código** que aplica en cualquier lenguaje:
  * **Python:** Con clases abstractas (`abc.ABC`) o `typing.Protocol` + `Pydantic`.
  * **TypeScript:** Con interfaces nativas en NestJS.
  * **Go:** Con interfaces implícitas.
  * **Java:** Spring Boot aplicando Domain-Driven Design (DDD).

---

### 4. Arquitectura de Microservicios Síncronos (REST / gRPC)

#### 4.1 Concepto
El sistema se descompone en un conjunto de **servicios autónomos, cada uno con su propio proceso y base de datos independiente**, que se comunican entre sí mediante llamadas directas de solicitud-respuesta a través de la red (típicamente HTTP/REST o gRPC).

```
[ Cliente Web ] 
      │ (HTTP)
      ▼
┌──────────────┐   (HTTP / gRPC)   ┌──────────────┐   (HTTP / gRPC)   ┌──────────────┐
│  API Gateway │ ─────────────────>│  Servicio A  │ ─────────────────>│  Servicio B  │
└──────────────┘                   └──────┬───────┘                   └──────┬───────┘
                                          ▼                                  ▼
                                     [ BD Serv A ]                      [ BD Serv B ]
```

#### 4.2 ¿En qué tipos de software y ambientes se usa?
* **Plataformas empresariales con múltiples equipos distribuidos:** Por ejemplo, un equipo de 8 personas mantiene el servicio de facturación y otro equipo mantiene el de usuarios.
* **Operaciones de transacciones de lectura/escritura rápidas:** Sistemas donde la respuesta debe ser inmediata ($<200\text{ ms}$).

#### 4.3 Ventajas
* **Poliglotismo:** El servicio de pagos puede programarse en Go, el de reportería en Python y el portal en NestJS.
* **Despliegues independientes:** Se puede actualizar el Servicio A sin detener el Servicio B.
* **Escalabilidad selectiva:** Si solo el Servicio B tiene alta carga, se replican instancias de B sin tocar el resto.

#### 4.4 Desventajas (Críticas para el contexto de este proyecto)
* **Acoplamiento temporal:** Si el Servicio A llama al Servicio B y B se cae, A falla o se cuelga.
* **Peligro de Timeouts en Tareas Largas:** Si una petición dura más de 30 o 60 segundos (como una auditoría de seguridad que dura minutos), los balanceadores de carga (Nginx, AWS ALB) o clientes HTTP **cortan la conexión con error `504 Gateway Timeout`**.
* **Efecto de cascada:** Una falla en un servicio aguas abajo puede colapsar todo el sistema distribuido.

#### 4.5 Frameworks y Tecnologías Recomendadas
* **Go:** Gin, Fiber, gRPC.
* **Java:** Spring Cloud / Quarkus.
* **Node.js:** Express, Fastify, NestJS Microservices.
* **Python:** FastAPI, gRPC Python.

---

### 5. Arquitectura de Microservicios Asíncronos / Basada en Eventos (Event-Driven Architecture - EDA)

#### 5.1 Concepto
Los servicios **nunca se comunican entre sí mediante llamadas bloqueantes directas**. En su lugar, un servicio emite un mensaje o evento hacia un **Intermediario de Mensajes (*Message Broker*)**, y los servicios consumidores procesan el trabajo de forma asíncrona a su propio ritmo.

```
[ Usuario ]
    │ (1. POST /scans)
    ▼
┌─────────────────────────┐
│   sec-agent-backend     │ (NestJS)
│  (API Gateway / Web)    │
└───────────┬─────────────┘
            │ (2. Encola ScanJob)
            ▼
┌─────────────────────────┐
│      BROKER REDIS       │ <--- [Cola Asíncrona / BullMQ]
└───────────┬─────────────┘
            │ (3. Consume Job cuando está listo)
            ▼
┌─────────────────────────┐
│    sec-agent-engine     │ (Python Worker / FastAPI)
│   (Auditoría / IA)      │
└───────────┬─────────────┘
            │ (4. Publica progreso y reporte)
            ▼
┌─────────────────────────┐
│      BROKER REDIS       │ <--- [Pub/Sub de Eventos]
└───────────┬─────────────┘
            │ (5. Notificación por WebSockets)
            ▼
[ Usuario: 75% Completado ]
```

#### 5.2 ¿En qué tipos de software y ambientes se usa?
* **Ciberseguridad y Auditoría Ofensiva (Pentesting):** Escaneos dinámicos, fuzzer de APIs y análisis de vulnerabilidades donde cada tarea toma entre 1 y 20 minutos.
* **Procesamiento de Inteligencia Artificial:** Inferencia de LLMs, transcripción de audio, procesamiento de video o visión por computadora.
* **Sistemas bancarios y e-commerce masivo:** Procesamiento de pagos, compensación financiera, generación de facturas electrónicas.

#### 5.3 Ventajas
* **Máxima resiliencia y desacoplamiento temporal:** Si el motor de Python se reinicia o está ocupado, el usuario no recibe un error; el trabajo espera pacientemente en la cola de Redis hasta que un worker esté libre.
* **Cero timeouts:** La API responde en milisegundos entregando un `scan_id`, y el usuario consulta el progreso por WebSockets o *polling*.
* **Escalabilidad elástica de workers:** Si hay 10 auditorías simultáneas, se pueden levantar 5 contenedores de Python en paralelo consumiendo la misma cola de Redis sin modificar una sola línea de código en NestJS.
* **Especialización tecnológica perfecta:** Permite usar TypeScript para el API Gateway y Python para las herramientas de ciberseguridad e IA.

#### 5.4 Desventajas
* **Mayor complejidad de infraestructura:** Requiere desplegar y monitorear un broker de mensajería (Redis, RabbitMQ o Kafka).
* **Consistencia eventual:** El resultado de la auditoría no está disponible al instante; el cliente debe manejar estados `PENDING`, `RUNNING`, `COMPLETED`.

#### 5.5 Frameworks y Tecnologías Recomendadas
* **Broker:** Redis (con BullMQ en Node.js o Celery/RQ en Python), RabbitMQ, Apache Kafka.
* **Productor:** NestJS (`@nestjs/bullmq` o microservicios Redis).
* **Consumidor:** Python (`arq`, `celery`, `redis-py` o workers en segundo plano con FastAPI).

---

### 6. Arquitectura Serverless / FaaS (Function-as-a-Service)

#### 6.1 Concepto
El desarrollador solo escribe funciones individuales sin administrar servidores. El proveedor en la nube (AWS, Google Cloud, Azure) levanta el contenedor bajo demanda cuando llega una petición, ejecuta la función y la apaga inmediatamente, cobrando solo por los milisegundos de cómputo utilizados.

```
[ Evento: Subida de YAML ] ──> [ AWS Lambda / Cloud Run ] ──(Se apaga tras ejecutar)──> [ Base de Datos ]
```

#### 6.2 ¿En qué tipos de software y ambientes se usa?
* Webhooks esporádicos (ej. recibir notificaciones de Stripe o GitHub).
* Redimensionamiento de imágenes subidas a S3.
* Tareas de automatización periódicas basadas en Cron.

#### 6.3 Ventajas
* Costo cero cuando nadie usa el sistema.
* Auto-escalado infinito sin configuración de servidores.

#### 6.4 Desventajas (Incompatible con este proyecto)
* **Límite de tiempo estricto:** La mayoría de funciones FaaS tienen un timeout máximo forzado (ej. 15 minutos en AWS Lambda).
* **Arranque en frío (*Cold Starts*):** Inicializar librerías pesadas como Playwright, Chromium headless o modelos locales puede tardar entre 5 y 15 segundos antes de procesar la primera petición.
* **Bloqueo de proveedor (*Vendor Lock-in*):** Dependencia de APIs propietarias de la nube.

---

## 3. Matriz Comparativa Global

| Criterio de Ingeniería | Monolito Centralizado | Monolito Modular | Microservicios Síncronos | Microservicios EDA (Asíncronos) | Arquitectura Hexagonal |
| :--- | :---: | :---: | :---: | :---: | :---: |
| **Nivel en la Arquitectura** | Macro | Macro | Macro | **Macro** | **Micro (Código)** |
| **Complejidad de Infraestructura** | Muy Baja | Baja | Alta | **Media-Alta** | N/A (Solo código) |
| **Soporte Políglota (Varios Lenguajes)**| Nulo | Nulo | Alto | **Excelente** | Alto |
| **Resiliencia ante Tareas Largas** | Muy Baja | Baja | Muy Baja (Timeouts) | **Máxima (Resiliente)**| N/A |
| **Escalabilidad Horizontal** | Costosa | Costosa | Buena | **Óptima (Por colas)** | N/A |
| **Facilidad para Pruebas Unitarias**| Media | Alta | Media | **Alta** | **Máxima** |
| **Sobrecarga de Red (Overhead)** | Nula | Nula | Alta | **Controlada** | Nula |

---

## 4. Decisión Arquitectónica Definitiva para el Proyecto `sec-agent`

Para el Proyecto de Grado en **Ingeniería de Sistemas (UMSS)**, la solución profesional adoptada es un **Enfoque Híbrido en Dos Niveles**:

```
                                  ARQUITECTURA HÍBRIDA FINAL
┌────────────────────────────────────────────────────────────────────────────────────────┐
│ NIVEL MACRO (Sistema Distribuido):                                                     │
│ Arquitectura de Microservicios Políglota Basada en Eventos (EDA)                      │
│   • sec-agent-backend  (NestJS / TypeScript) : Plataforma Web, Auth, API Gateway       │
│   • queue-broker       (Redis / BullMQ)      : Desacoplamiento temporal y resiliencia │
│   • sec-agent-engine   (Python / FastAPI)    : Motor de Pentesting e IA Asíncrono      │
├────────────────────────────────────────────────────────────────────────────────────────┤
│ NIVEL MICRO (Estructura Interna de sec-agent-engine):                                  │
│ Arquitectura Hexagonal (Puertos y Adaptadores)                                         │
│   • Núcleo Puro        : Modelos Pydantic, Ciclo ReAct, Algoritmos Diferenciales       │
│   • Puertos            : Interfaces abstractas de escaneo, LLM y HTTP                  │
│   • Adaptadores        : Implementaciones con HTTPX, Playwright, Gemini API y FastAPI │
└────────────────────────────────────────────────────────────────────────────────────────┘
```

---

## 5. Argumentación y Defensa Académica ante el Tribunal de la UMSS

Cuando el tribunal examinador o docente formule la pregunta:  
*“¿Por qué seleccionó esta arquitectura y no un monolito en Python o microservicios síncronos convencionales?”*

La respuesta formal de defensa técnica es la siguiente:

1. **Justificación contra el Monolito:**  
   *"Un monolito puro habría forzado a elegir un solo lenguaje de desarrollo. TypeScript con NestJS ofrece el mejor ecosistema para construir APIs empresariales seguras, robustas y tipadas con manejo de WebSockets; mientras que Python es el estándar indiscutible para herramientas de ciberseguridad, automatización de navegadores con Playwright y modelos fundacionales de IA. Obligar a Python a manejar la plataforma web completa o a Node.js a procesar la IA habría degradado la calidad del software."*

2. **Justificación contra los Microservicios Síncronos Directos (HTTP):**  
   *"Una auditoría de seguridad sobre una API toma desde varios minutos hasta horas. Si la comunicación entre el backend y el motor fuera síncrona mediante HTTP tradicional, las peticiones colapsarían por tiempo de espera agotado (`Connection Timeout` o `HTTP 504`). Al incorporar una cola de mensajes asíncrona con Redis, se garantiza la total resiliencia del sistema: el usuario recibe una confirmación inmediata, las tareas se procesan en segundo plano de forma no bloqueante y el progreso se transmite reactivamente por WebSockets."*

3. **Justificación de la Arquitectura Hexagonal interna:**  
   *"Dentro de `sec-agent-engine`, la lógica de detección matemática y el ciclo ReAct residen en el núcleo de dominio sin depender directamente de librerías externas. Esto permite que el motor sea agnóstico al modelo de lenguaje: mañana es posible sustituir la API de Gemini por un modelo local en Ollama sin modificar una sola línea de los algoritmos de detección de SQLi o XSS."*
