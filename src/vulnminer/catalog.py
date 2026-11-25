"""Catálogo oficial OWASP Top 10:2025, OWASP API Security Top 10:2023 y mapeo CWE."""

from __future__ import annotations

OWASP_2025_CATALOG: dict[str, dict] = {
    "A01:2025": {
        "code": "A01:2025",
        "standard": "OWASP Top 10:2025",
        "name_es": "Pérdida de control de acceso",
        "name_en": "Broken Access Control",
        "evaluated": True,
        "default_severity": "Alta",
        "severity_justification": "Permite el acceso o modificación no autorizada de recursos y datos de otros usuarios.",
        "cwe_ids": ["CWE-639", "CWE-285", "CWE-862", "CWE-915", "CWE-918"],
        "remediation": (
            "Verificar explícitamente la identidad y los permisos del sujeto sobre cada recurso "
            "(validación de propiedad y control basado en roles) en el servidor antes de ejecutar la operación."
        ),
    },
    "A02:2025": {
        "code": "A02:2025",
        "standard": "OWASP Top 10:2025",
        "name_es": "Configuración de seguridad incorrecta",
        "name_en": "Security Misconfiguration",
        "evaluated": True,
        "default_severity": "Media",
        "severity_justification": "Expone superficie de ataque innecesaria, cabeceras permisivas o privilegios elevados en despliegue.",
        "cwe_ids": ["CWE-16", "CWE-942", "CWE-215", "CWE-250", "CWE-770"],
        "remediation": (
            "Aplicar endurecimiento por defecto: deshabilitar modo depuración en producción, restringir CORS "
            "a orígenes autorizados, limitar endpoints administrativos y ejecutar contenedores sin privilegios root."
        ),
    },
    "A03:2025": {
        "code": "A03:2025",
        "standard": "OWASP Top 10:2025",
        "name_es": "Fallas en la cadena de suministro de software",
        "name_en": "Software Supply Chain Failures",
        "evaluated": True,
        "default_severity": "Alta",
        "severity_justification": "El uso de dependencias sin versión fijada, etiquetas mutables o componentes obsoletos facilita el compromiso transitivo.",
        "cwe_ids": ["CWE-1104", "CWE-829", "CWE-1357"],
        "remediation": (
            "Fijar versiones exactas con hashes de integridad (lockfiles), fijar digests de imágenes base "
            "y auditar periódicamente las dependencias contra bases de vulnerabilidades conocidas."
        ),
    },
    "A04:2025": {
        "code": "A04:2025",
        "standard": "OWASP Top 10:2025",
        "name_es": "Fallas criptográficas",
        "name_en": "Cryptographic Failures",
        "evaluated": True,
        "default_severity": "Alta",
        "severity_justification": "Compromete la confidencialidad de credenciales, claves o datos sensibles mediante algoritmos débiles o secretos embebidos.",
        "cwe_ids": ["CWE-327", "CWE-328", "CWE-798", "CWE-319"],
        "remediation": (
            "Reemplazar algoritmos obsoletos (MD5, SHA-1, DES, ECB) por AES-GCM y Argon2/bcrypt, "
            "habilitar TLS verificado y gestionar secretos exclusivamente mediante variables de entorno o bóvedas."
        ),
    },
    "A05:2025": {
        "code": "A05:2025",
        "standard": "OWASP Top 10:2025",
        "name_es": "Inyección",
        "name_en": "Injection",
        "evaluated": True,
        "default_severity": "Crítica",
        "severity_justification": "Permite la ejecución arbitraria de consultas SQL o comandos del sistema operativo mediante entrada no saneada.",
        "cwe_ids": ["CWE-89", "CWE-78", "CWE-94"],
        "remediation": (
            "Emplear consultas parametrizadas o sentencias preparadas en ORM/drivers, evitar concatenación "
            "de cadenas en comandos del sistema y validar estrictamente toda entrada externa."
        ),
    },
    "A06:2025": {
        "code": "A06:2025",
        "standard": "OWASP Top 10:2025",
        "name_es": "Diseño inseguro",
        "name_en": "Insecure Design",
        "evaluated": False,
        "non_evaluated_reason": "Requiere modelado de amenazas y revisión arquitectónica de requisitos fuera del alcance del análisis estático de código.",
        "default_severity": "Media",
        "severity_justification": "Fallas estructurales de diseño requieren revisión arquitectónica.",
        "cwe_ids": ["CWE-209", "CWE-256"],
        "remediation": "Incorporar modelado de amenazas y patrones de diseño seguro desde la fase de arquitectura.",
    },
    "A07:2025": {
        "code": "A07:2025",
        "standard": "OWASP Top 10:2025",
        "name_es": "Fallas de autenticación",
        "name_en": "Authentication Failures",
        "evaluated": True,
        "default_severity": "Alta",
        "severity_justification": "Permite suplantación de identidad, falsificación de tokens JWT o acceso sin verificación válida de credenciales.",
        "cwe_ids": ["CWE-287", "CWE-347", "CWE-521", "CWE-384"],
        "remediation": (
            "Validar firmas criptográficas de tokens JWT con lista explícita de algoritmos seguros, "
            "comparar credenciales con funciones resistentes a ataques de temporización y exigir expiración corta."
        ),
    },
    "A08:2025": {
        "code": "A08:2025",
        "standard": "OWASP Top 10:2025",
        "name_es": "Fallas en la integridad del software o de los datos",
        "name_en": "Software or Data Integrity Failures",
        "evaluated": False,
        "non_evaluated_reason": "Su verificación integral exige auditoría de pipelines CI/CD y firmas de artefactos en tiempo de despliegue.",
        "default_severity": "Alta",
        "severity_justification": "Compromete la integridad de artefactos o flujos de actualización.",
        "cwe_ids": ["CWE-502", "CWE-345"],
        "remediation": "Verificar firmas digitales de artefactos y evitar la deserialización de fuentes no confiables.",
    },
    "A09:2025": {
        "code": "A09:2025",
        "standard": "OWASP Top 10:2025",
        "name_es": "Fallas en el registro, alerta y monitoreo de seguridad",
        "name_en": "Security Logging and Alerting Failures",
        "evaluated": False,
        "non_evaluated_reason": "Depende de la infraestructura centralizada de telemetría, SIEM y reglas de alerta en ejecución.",
        "default_severity": "Media",
        "severity_justification": "Impide detectar incidentes activos o reconstruir trazas forenses.",
        "cwe_ids": ["CWE-778", "CWE-223"],
        "remediation": "Centralizar registros estructurados de eventos de autenticación, autorización y errores críticos.",
    },
    "A10:2025": {
        "code": "A10:2025",
        "standard": "OWASP Top 10:2025",
        "name_es": "Manejo inadecuado de condiciones excepcionales",
        "name_en": "Mishandling of Exceptional Conditions",
        "evaluated": True,
        "default_severity": "Media",
        "severity_justification": "La exposición de trazas de pila o el silenciamiento de excepciones revela arquitectura interna u oculta fallos de seguridad.",
        "cwe_ids": ["CWE-209", "CWE-755", "CWE-390"],
        "remediation": (
            "Capturar excepciones de forma específica, registrar el detalle únicamente en logs internos "
            "y devolver respuestas de error genéricas y controladas al cliente."
        ),
    },
}

OWASP_API_2023_CATALOG: dict[str, dict] = {
    "API1:2023": {
        "code": "API1:2023",
        "standard": "OWASP API Security Top 10:2023",
        "name_es": "Autorización incorrecta a nivel de objeto",
        "name_en": "Broken Object Level Authorization",
        "evaluated": True,
        "default_severity": "Alta",
        "severity_justification": "Un cliente puede manipular identificadores de objeto en rutas o parámetros para acceder a registros ajenos.",
        "cwe_ids": ["CWE-639"],
        "remediation": (
            "Comprobar en cada endpoint que el identificador del recurso pertenece al usuario autenticado "
            "o que su rol posee autorización explícita sobre dicho objeto."
        ),
    },
    "API2:2023": {
        "code": "API2:2023",
        "standard": "OWASP API Security Top 10:2023",
        "name_es": "Autenticación incorrecta",
        "name_en": "Broken Authentication",
        "evaluated": True,
        "default_severity": "Alta",
        "severity_justification": "Debilidades en la validación de tokens o mecanismos de inicio de sesión permiten secuestro de cuentas en la API.",
        "cwe_ids": ["CWE-287", "CWE-347"],
        "remediation": (
            "Exigir validación estricta de firma, emisor y expiración en JWT, prohibir algoritmo 'none' "
            "y proteger todos los endpoints privados mediante middleware de autenticación."
        ),
    },
    "API3:2023": {
        "code": "API3:2023",
        "standard": "OWASP API Security Top 10:2023",
        "name_es": "Autorización incorrecta a nivel de propiedades del objeto",
        "name_en": "Broken Object Property Level Authorization",
        "evaluated": True,
        "default_severity": "Alta",
        "severity_justification": "La asignación masiva de propiedades del cuerpo de la solicitud permite alterar atributos sensibles como roles o saldos.",
        "cwe_ids": ["CWE-915"],
        "remediation": (
            "Utilizar DTOs o esquemas de validación explícitos que filtren únicamente los campos permitidos "
            "en operaciones de creación y actualización."
        ),
    },
    "API4:2023": {
        "code": "API4:2023",
        "standard": "OWASP API Security Top 10:2023",
        "name_es": "Consumo ilimitado de recursos",
        "name_en": "Unrestricted Resource Consumption",
        "evaluated": True,
        "default_severity": "Media",
        "severity_justification": "La ausencia de límites de paginación, tasa o tamaño de carga expone al microservicio a denegación de servicio.",
        "cwe_ids": ["CWE-770", "CWE-400"],
        "remediation": (
            "Establecer límites máximos de paginación, aplicar rate limiting por cliente y restringir "
            "el tamaño de payload y tiempos de espera en cada endpoint."
        ),
    },
    "API5:2023": {
        "code": "API5:2023",
        "standard": "OWASP API Security Top 10:2023",
        "name_es": "Autorización incorrecta a nivel de función",
        "name_en": "Broken Function Level Authorization",
        "evaluated": False,
        "non_evaluated_reason": "Exige matriz completa de roles y pruebas funcionales dinámicas sobre rutas administrativas.",
        "default_severity": "Alta",
        "severity_justification": "Permite invocación de funciones administrativas por usuarios sin privilegios.",
        "cwe_ids": ["CWE-285"],
        "remediation": "Denegar acceso por defecto y exigir verificación de rol a nivel de controlador o gateway.",
    },
    "API6:2023": {
        "code": "API6:2023",
        "standard": "OWASP API Security Top 10:2023",
        "name_es": "Acceso ilimitado a flujos de negocio sensibles",
        "name_en": "Unrestricted Access to Sensitive Business Flows",
        "evaluated": False,
        "non_evaluated_reason": "Depende de reglas de negocio específicas y análisis de comportamiento en producción.",
        "default_severity": "Media",
        "severity_justification": "Facilita automatización abusiva de flujos críticos de negocio.",
        "cwe_ids": ["CWE-799"],
        "remediation": "Implementar controles anti-automatización y límites transaccionales por identidad.",
    },
    "API7:2023": {
        "code": "API7:2023",
        "standard": "OWASP API Security Top 10:2023",
        "name_es": "Falsificación de solicitudes del lado del servidor",
        "name_en": "Server Side Request Forgery",
        "evaluated": True,
        "default_severity": "Alta",
        "severity_justification": "Permite que el servidor realice peticiones hacia red interna o servicios de metadatos controlados por entrada del usuario.",
        "cwe_ids": ["CWE-918"],
        "remediation": (
            "Validar las URLs de destino contra una lista blanca estricta de esquemas y dominios permitidos, "
            "bloqueando rangos de direcciones IP privadas y loopback."
        ),
    },
    "API8:2023": {
        "code": "API8:2023",
        "standard": "OWASP API Security Top 10:2023",
        "name_es": "Configuración de seguridad incorrecta",
        "name_en": "Security Misconfiguration",
        "evaluated": True,
        "default_severity": "Media",
        "severity_justification": "Configuraciones permisivas en CORS, TLS o endpoints de diagnóstico exponen la API a explotación directa.",
        "cwe_ids": ["CWE-16", "CWE-942", "CWE-215"],
        "remediation": (
            "Desactivar Swagger/Actuator públicos en producción, configurar CORS restringido "
            "y aplicar cabeceras de seguridad HTTP obligatorias."
        ),
    },
    "API9:2023": {
        "code": "API9:2023",
        "standard": "OWASP API Security Top 10:2023",
        "name_es": "Gestión inadecuada del inventario de API",
        "name_en": "Improper Inventory Management",
        "evaluated": False,
        "non_evaluated_reason": "Requiere contraste con inventarios de despliegue, API Gateways activos y entornos heredados.",
        "default_severity": "Media",
        "severity_justification": "Versiones obsoletas expuestas carecen de controles de seguridad actuales.",
        "cwe_ids": ["CWE-1059"],
        "remediation": "Mantener inventario actualizado de versiones de API y retirar endpoints deprecados.",
    },
    "API10:2023": {
        "code": "API10:2023",
        "standard": "OWASP API Security Top 10:2023",
        "name_es": "Consumo inseguro de API",
        "name_en": "Unsafe Consumption of APIs",
        "evaluated": False,
        "non_evaluated_reason": "Requiere conocimiento del contrato de confianza y validación de APIs de terceros en tiempo de ejecución.",
        "default_severity": "Media",
        "severity_justification": "Confiar ciegamente en respuestas de terceros introduce riesgos indirectos.",
        "cwe_ids": ["CWE-20"],
        "remediation": "Validar esquemas, aplicar timeouts y sanear toda respuesta recibida de APIs externas.",
    },
}

ALL_CATALOG: dict[str, dict] = {**OWASP_2025_CATALOG, **OWASP_API_2023_CATALOG}

EVALUATED_LABELS: list[str] = [
    code for code, meta in ALL_CATALOG.items() if meta["evaluated"]
]

NON_EVALUATED_LABELS: list[str] = [
    code for code, meta in ALL_CATALOG.items() if not meta["evaluated"]
]

# Correspondencia documentada CWE -> OWASP Top 10:2025 y OWASP API Security Top 10:2023
CWE_OWASP_MAPPING: list[dict[str, str]] = [
    {
        "cwe_id": "CWE-639",
        "cwe_name": "Authorization Bypass Through User-Controlled Key (IDOR/BOLA)",
        "owasp_2025": "A01:2025",
        "owasp_api_2023": "API1:2023",
        "rationale": "Acceso directo a objetos mediante identificador sin verificar propiedad del sujeto autenticado.",
    },
    {
        "cwe_id": "CWE-915",
        "cwe_name": "Improperly Controlled Modification of Dynamically-Determined Object Attributes",
        "owasp_2025": "A01:2025",
        "owasp_api_2023": "API3:2023",
        "rationale": "Asignación masiva de propiedades del objeto desde el payload de la petición HTTP.",
    },
    {
        "cwe_id": "CWE-918",
        "cwe_name": "Server-Side Request Forgery (SSRF)",
        "owasp_2025": "A01:2025",
        "owasp_api_2023": "API7:2023",
        "rationale": "Invocación de recursos HTTP internos o externos usando URL controlada por el usuario sin lista blanca.",
    },
    {
        "cwe_id": "CWE-942",
        "cwe_name": "Permissive Cross-domain Policy with Untrusted Domains",
        "owasp_2025": "A02:2025",
        "owasp_api_2023": "API8:2023",
        "rationale": "Política CORS abierta (*) combinada con exposición de APIs y credenciales.",
    },
    {
        "cwe_id": "CWE-215",
        "cwe_name": "Insertion of Sensitive Information Into Debugging Code",
        "owasp_2025": "A02:2025",
        "owasp_api_2023": "API8:2023",
        "rationale": "Modo depuración o endpoints de diagnóstico/Actuator habilitados en configuración de servicio.",
    },
    {
        "cwe_id": "CWE-250",
        "cwe_name": "Execution with Unnecessary Privileges",
        "owasp_2025": "A02:2025",
        "owasp_api_2023": "API8:2023",
        "rationale": "Contenedores o servicios ejecutados como usuario root o en modo privilegiado.",
    },
    {
        "cwe_id": "CWE-770",
        "cwe_name": "Allocation of Resources Without Limits or Throttling",
        "owasp_2025": "A02:2025",
        "owasp_api_2023": "API4:2023",
        "rationale": "Endpoints sin límite de paginación, tamaño de carga o control de tasa de peticiones.",
    },
    {
        "cwe_id": "CWE-1104",
        "cwe_name": "Use of Unmaintained Third Party Components",
        "owasp_2025": "A03:2025",
        "owasp_api_2023": "",
        "rationale": "Dependencias sin versión fijada, etiquetas latest o librerías con vulnerabilidades conocidas.",
    },
    {
        "cwe_id": "CWE-327",
        "cwe_name": "Use of a Broken or Risky Cryptographic Algorithm",
        "owasp_2025": "A04:2025",
        "owasp_api_2023": "",
        "rationale": "Uso de MD5, SHA-1, DES o cifrado en modo ECB para contraseñas o datos sensibles.",
    },
    {
        "cwe_id": "CWE-798",
        "cwe_name": "Use of Hard-coded Credentials",
        "owasp_2025": "A04:2025",
        "owasp_api_2023": "API2:2023",
        "rationale": "Claves secretas, contraseñas o llaves JWT codificadas directamente en código fuente o YAML.",
    },
    {
        "cwe_id": "CWE-89",
        "cwe_name": "Improper Neutralization of Special Elements used in an SQL Command",
        "owasp_2025": "A05:2025",
        "owasp_api_2023": "",
        "rationale": "Construcción dinámica de sentencias SQL concatenando parámetros de entrada del usuario.",
    },
    {
        "cwe_id": "CWE-78",
        "cwe_name": "Improper Neutralization of Special Elements used in an OS Command",
        "owasp_2025": "A05:2025",
        "owasp_api_2023": "",
        "rationale": "Ejecución de comandos del sistema operativo con shell=True o concatenación de argumentos externos.",
    },
    {
        "cwe_id": "CWE-347",
        "cwe_name": "Improper Verification of Cryptographic Signature",
        "owasp_2025": "A07:2025",
        "owasp_api_2023": "API2:2023",
        "rationale": "Decodificación de tokens JWT omitiendo la verificación de firma o permitiendo algoritmo none.",
    },
    {
        "cwe_id": "CWE-287",
        "cwe_name": "Improper Authentication",
        "owasp_2025": "A07:2025",
        "owasp_api_2023": "API2:2023",
        "rationale": "Validación débil de credenciales o bypass de autenticación en controladores de API.",
    },
    {
        "cwe_id": "CWE-209",
        "cwe_name": "Generation of Error Message Containing Sensitive Information",
        "owasp_2025": "A10:2025",
        "owasp_api_2023": "",
        "rationale": "Retorno directo de stack traces o mensajes internos de excepciones en la respuesta HTTP.",
    },
    {
        "cwe_id": "CWE-390",
        "cwe_name": "Detection of Error Condition Without Action",
        "owasp_2025": "A10:2025",
        "owasp_api_2023": "",
        "rationale": "Bloques catch/except vacíos que silencian errores críticos sin registro ni propagación controlada.",
    },
]

# Descripciones legibles por patrón/etiqueta
LABEL_DESCRIPTIONS: dict[str, str] = {
    "A01:2025": "Posible pérdida de control de acceso sobre recursos o propiedades",
    "A02:2025": "Posible configuración de seguridad incorrecta en código o despliegue",
    "A03:2025": "Posible riesgo en cadena de suministro por dependencias no fijadas u obsoletas",
    "A04:2025": "Posible falla criptográfica o exposición de credenciales embebidas",
    "A05:2025": "Posible inyección SQL o de comandos del sistema operativo",
    "A07:2025": "Posible falla de autenticación o verificación insegura de tokens",
    "A10:2025": "Posible manejo inadecuado de excepciones o exposición de trazas internas",
    "API1:2023": "Autorización insuficiente a nivel de objeto (BOLA/IDOR) en endpoint",
    "API2:2023": "Autenticación incorrecta o verificación deficiente de tokens en API",
    "API3:2023": "Autorización insuficiente a nivel de propiedades del objeto (Mass Assignment)",
    "API4:2023": "Consumo ilimitado de recursos por ausencia de límites de paginación o tasa",
    "API7:2023": "Posible falsificación de solicitudes del lado del servidor (SSRF)",
    "API8:2023": "Configuración de seguridad incorrecta expuesta en la API o servicio",
}

# Categorías que requieren verificación manual o dinámica por naturaleza
MANUAL_VERIFICATION_LABELS: set[str] = {
    "A01:2025", "API1:2023", "API3:2023", "API4:2023", "A10:2025"
}


def infer_cwe_for_labels(labels: list[str], code_lower: str) -> str:
    """Determina el identificador CWE más consistente con las etiquetas predichas y evidencia."""
    label_set = set(labels)
    if "API1:2023" in label_set:
        return "CWE-639"
    if "API3:2023" in label_set:
        return "CWE-915"
    if "API7:2023" in label_set:
        return "CWE-918"
    if "API4:2023" in label_set:
        return "CWE-770"
    if "A05:2025" in label_set:
        if any(k in code_lower for k in ["exec(", "subprocess", "os.system", "runtime.getruntime", "child_process", "shell=true"]):
            return "CWE-78"
        return "CWE-89"
    if "A07:2025" in label_set or "API2:2023" in label_set:
        if "jwt" in code_lower or "token" in code_lower or "verify_signature" in code_lower:
            return "CWE-347"
        return "CWE-287"
    if "A04:2025" in label_set:
        if any(k in code_lower for k in ["md5", "sha1", "des", "ecb", "cipher"]):
            return "CWE-327"
        return "CWE-798"
    if "A03:2025" in label_set:
        return "CWE-1104"
    if "A10:2025" in label_set:
        if any(k in code_lower for k in ["traceback", "printstacktrace", "err.stack", "str(e)", "e.getmessage"]):
            return "CWE-209"
        return "CWE-390"
    if "A02:2025" in label_set or "API8:2023" in label_set:
        if "cors" in code_lower or "allowedorigins" in code_lower or "allow_origins" in code_lower:
            return "CWE-942"
        if "user root" in code_lower or "privileged: true" in code_lower:
            return "CWE-250"
        return "CWE-215"
    if "A01:2025" in label_set:
        return "CWE-639"
    return "No determinado"
