# Diccionario y protocolo del dataset

El corpus de entrenamiento es sintético y se genera con `scripts/01_generate_dataset.py`. Los ejemplos representan patrones locales de riesgo y controles seguros en Python, Java, JavaScript, TypeScript y configuraciones. No son extracciones de repositorios reales, OWASP Benchmark o NIST SARD. Las referencias oficiales definen las categorías, sin atribuirles la autoría de estos fragmentos.

| Campo | Significado |
| --- | --- |
| id | Identificador determinista del registro. |
| project_origin | Identidad sintética de familia; no representa un repositorio. |
| template_family | Generador, lenguaje e índice de variante estructural. |
| generator | Función generadora del tipo de ejemplo. |
| split | train, val o test; una familia pertenece solo a una partición. |
| source | Declaración explícita de origen sintético. |
| source_reference | Archivo y línea de la función que construye el ejemplo. |
| label_rationale | Familia y patrón que justifican el etiquetado controlado. |
| language | python, java, javascript, typescript o config. |
| file_type | source o config. |
| is_vulnerable | 1 si hay un patrón etiquetado; 0 si el control local del ejemplo es seguro. |
| vuln_type | Descripción técnica del patrón. |
| cwe_id | Debilidad orientativa; NONE para negativos. |
| owasp_2025 | Categorías de OWASP Top 10:2025, separadas por punto y coma. |
| owasp_api_2023 | Categorías API Security Top 10:2023, separadas por punto y coma. |
| labels | Unión de categorías aplicables. |
| code_sha256 | Hash del código tras eliminar comentarios de línea completa y normalizar espacios. |
| code | Fragmento original generado. |

## Etiquetado y alcance

Las etiquetas se definen en cada generador antes de entrenar: acceso por ID sin propiedad, asignación masiva, URL externa sin restricción, concatenación SQL/comandos, criptografía insegura, autenticación, configuración permisiva, recursos sin límite, confianza en componentes y excepciones. Las condiciones de inseguridad son supuestos controlados del laboratorio, no diagnósticos completos de aplicaciones. Los contraejemplos añaden controles locales como propiedad, parametrización, validación, límites y verificación de firma.

Una etiqueta negativa no certifica que el fragmento sea seguro para todos los usos. Las etiquetas y CWE requieren revisión de dominio antes de ampliar el dataset a producción. La tabla `cwe_owasp_mapping.csv` es orientativa; las correspondencias no implican que todas las ocurrencias de un CWE sean vulnerabilidades explotables.

El caso `REC-0592`, que utiliza `yaml.UnsafeLoader`, corresponde a deserialización insegura: `A08:2025` / `CWE-502`. Se incluye en el dataset principal y en test como vulnerable. A08 no está entre las clases entrenadas: el manifiesto y la evaluación lo indican explícitamente. Las métricas binarias incluyen el caso y las métricas multietiqueta puntúan solo las 13 categorías evaluadas; no se interpreta como ejemplo seguro ni se reclasifica como A03.

## Muestreo y separación

La semilla fija reproduce el conjunto completo. Se eliminan duplicados tras ignorar comentarios de línea completa y diferencias de espacios. Las familias de plantillas se asignan completas a una partición; el reparto busca aproximadamente 60/20/20 de registros dentro de cada tipo, conservando familias indivisibles. Todas las categorías evaluadas y negativos deben aparecer en cada partición. Las referencias de categorías no entrenadas se conservan y contabilizan explícitamente, sin exigir muestras en las tres particiones.

`src/vulnminer/data_quality.py` comprueba mínimos, duplicados, IDs, consistencia binaria, cobertura y disyunción de familias. `data/processed/dataset_manifest.json` guarda conteos y hashes. TF-IDF y estandarización se ajustan solo en train; validación selecciona hiperparámetros y umbrales. Test queda reservado para evaluación. No hay casos añadidos manualmente fuera del generador.

## Evaluación externa

`evaluation/external/sources.json` fija repositorios, commits, rutas y SHA-256 de archivos de VAmPI y NodeGoat, con sus licencias. `cases.json` contiene rangos, etiquetas, CWE y criterios definidos antes de inferencia. Esos 12 fragmentos no forman parte del dataset ni de la selección de modelo. Los archivos completos seleccionados se escanean, pero las métricas de ubicación se calculan únicamente en los rangos anotados; no se presume que el resto sea seguro.

Los ejemplos externos son aplicaciones educativas, no una muestra representativa de producción ni despliegues completos de microservicios. Deben interpretarse con VAmPI vulnerable y con los supuestos de contexto indicados. La evaluación externa no se usa para ajustar el modelo.
