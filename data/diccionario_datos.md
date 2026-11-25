# Diccionario de Datos, Fuentes y Justificación del Muestreo (Fase 1: Sample)

## 1. Descripción del Conjunto de Datos
El archivo `data/raw/dataset_vulnerabilidades.csv` contiene fragmentos de código fuente y archivos de configuración correspondientes a arquitecturas de microservicios en Python, Java, JavaScript, TypeScript y formatos de despliegue (YAML, Properties, Dockerfile, docker-compose, manifiestos de dependencias). Cada registro posee etiquetado binario (`is_vulnerable`) y multietiqueta conforme a OWASP Top 10:2025 y OWASP API Security Top 10:2023, con trazabilidad hacia identificadores CWE.

## 2. Diccionario de Datos

| Campo | Tipo | Descripción | Ejemplo |
| :--- | :--- | :--- | :--- |
| `id` | String | Identificador único del registro en el dataset. | `REC-0001` |
| `project_origin` | String | Proyecto de origen utilizado para garantizar la separación sin fuga de datos. | `proj_ecom_core` |
| `split` | String | Partición asignada (`train`, `val`, `test`) según `project_origin`. | `train` |
| `source` | String | Procedencia documentada del patrón o referencia pública utilizada. | `OWASP Benchmark + Casos controlados ESPE` |
| `language` | String | Lenguaje de programación o categoría de configuración (`python`, `java`, `javascript`, `typescript`, `config`). | `typescript` |
| `file_type` | String | Tipo de artefacto (`source` para código fuente, `config` para configuración/dependencias). | `source` |
| `is_vulnerable` | Integer | Etiqueta binaria: `1` si presenta patrón vulnerable, `0` si corresponde a implementación segura. | `1` |
| `vuln_type` | String | Clasificación técnica resumida del patrón observado. | `BOLA / IDOR` |
| `cwe_id` | String | Identificador de debilidad CWE asociado (`NONE` para ejemplos seguros). | `CWE-639` |
| `owasp_2025` | String | Categoría(s) aplicable(s) de OWASP Top 10:2025 separadas por `;`. | `A01:2025` |
| `owasp_api_2023` | String | Categoría(s) aplicable(s) de OWASP API Security Top 10:2023 separadas por `;`. | `API1:2023` |
| `labels` | String | Conjunto consolidado de etiquetas OWASP aplicables separadas por `;`. | `A01:2025;API1:2023` |
| `code` | Text | Fragmento de código fuente o bloque de configuración analizado. | `@Get("orders/:id") ...` |

## 3. Fuentes Utilizadas
1. **OWASP Benchmark Project** (`https://owasp.org/www-project-benchmark/`): Referencia para patrones de inyección SQL, inyección de comandos y fallas criptográficas en entornos Java y web.
2. **NIST Software Assurance Reference Dataset (SARD)** (`https://samate.nist.gov/SARD/`): Referencia para casos de prueba etiquetados con CWE (CWE-89, CWE-78, CWE-327, CWE-798, CWE-209).
3. **OWASP API Security Top 10:2023 y OWASP Top 10:2025**: Definición oficial de categorías, debilidades CWE asociadas y escenarios típicos en microservicios REST (BOLA, BOPLA, Broken Auth, SSRF, Resource Consumption, Misconfiguration).
4. **Casos controlados de microservicios desarrollados para el laboratorio**: Ejemplos sintéticos y controlados en FastAPI (Python), NestJS (TypeScript), Express (JavaScript), Spring Boot (Java), Docker y YAML, incluyendo contraejemplos seguros (consultas parametrizadas, verificación de propiedad, listas blancas SSRF, paginación acotada y manejo controlado de excepciones).

## 4. Justificación del Procedimiento de Muestreo
- **Cobertura multilingüe y multiestándar**: Se incluyeron 4 lenguajes de programación soportados (Python, Java, JavaScript, TypeScript) y archivos de configuración, cubriendo 7 categorías de OWASP Top 10:2025 y 6 categorías de OWASP API Security Top 10:2023 (superando los mínimos exigidos de 5 y 4 respectivamente).
- **Control de ejemplos negativos**: Más del 28 % del dataset corresponde a ejemplos seguros (no vulnerables) que comparten vocabulario de negocio y sintaxis de endpoints con los ejemplos vulnerables, obligando al modelo a aprender patrones de seguridad reales y reduciendo falsos positivos.
- **Partición libre de fuga de datos (Group Split)**: Los registros se distribuyeron en 20 proyectos de origen independientes (`14` para entrenamiento ~70 %, `3` para validación ~15 % y `3` para prueba ~15 %), verificando deduplicación exacta antes de persistir el archivo.
- **Declaración explícita de categorías no evaluadas**: Las categorías `A06:2025`, `A08:2025`, `A09:2025`, `API5:2023`, `API6:2023`, `API9:2023` y `API10:2023` se registran en el catálogo oficial como `No evaluada` debido a que requieren análisis arquitectónico, telemetría en ejecución o contexto de lógica de negocio fuera del análisis estático.
