# VulnMiner ESPE

Herramienta CLI de clasificación supervisada de posibles vulnerabilidades en código de microservicios. Aplica SEMMA, compara Regresión Logística, SVM y Random Forest e integra el modelo seleccionado con reportes JSON y HTML. Soporta Python, Java, JavaScript, TypeScript y configuraciones. No utiliza LLM ni analizadores externos como motor de decisión.

Universidad de las Fuerzas Armadas ESPE · Desarrollo de Software Seguro. Docente: Prof. Geovanny Cudco. Estudiante: Luis Alejandro Montufar Calvache.

## Alcance y resultados

El análisis de API es estático: examina código de rutas y archivos OpenAPI; no realiza peticiones HTTP ni confirma explotación. Los hallazgos requieren verificación. El modelo cubre 13 categorías de OWASP Top 10:2025 y API Security Top 10:2023; las siete restantes aparecen explícitamente como no evaluadas.

<!-- RESULTS_START -->
Dataset: **1069 registros**, incluidos **340 seguros**. Particiones train/val/test: **637/230/202**. Cero duplicados normalizados y cero familias compartidas.

Modelo seleccionado: **Logistic Regression (L2, C=2.0)**. F1 binario del test sintético: **0.96**; F1 macro multietiqueta: **0.7645**.

Evaluación externa: F1 binario **0.7778**; F1 macro en categorías con soporte **0.0**. El resultado externo evidencia fallos de clasificación OWASP que requieren ampliar el entrenamiento con datos independientes.
<!-- RESULTS_END -->

La evaluación externa tiene solo 12 fragmentos de dos aplicaciones educativas. Sus etiquetas negativas se limitan al contexto inspeccionado. Los resultados externos muestran límites de clasificación; no justifican afirmar generalización a producción. No se usan para modificar pesos, umbrales ni seleccionar el modelo.

## Instalación

Python 3.10 o superior. Para usar y reproducir todos los entregables:

```powershell
python -m venv .venv
.venv\Scripts\python.exe -m pip install -r requirements-dev.txt
.venv\Scripts\python.exe -m pip install -e . --no-build-isolation
```

En Linux/macOS, utilizar `.venv/bin/python` y `.venv/bin/vulnminer`. Las dependencias exactas de la ejecución entregada se registran en `requirements-lock.txt`; pueden requerir una versión de Python/plataforma compatible. `requirements-dev.txt` declara las dependencias para otras versiones soportadas.

## Escaneo desde la raíz

Desde la raíz de este repositorio:

```powershell
.venv\Scripts\vulnminer.exe scan demo-microservicios --standards owasp2025,api2023 --format json,html --output reportes
```

También funciona desde la raíz del proyecto objetivo, después de activar el entorno:

```powershell
.venv\Scripts\Activate.ps1
cd demo-microservicios
vulnminer scan . --format json,html --output ../reportes
```

Opciones: `--standards owasp2025,api2023`, `--format json,html`, `--min-confidence 0.45`, `--model ruta/al/modelo.pkl.gz`. La confianza admite valores finitos entre 0 y 1. Las opciones desconocidas generan error. Para otros proyectos usar `vulnminer scan RUTA`. El paquete se instala en modo editable para conservar el acceso al modelo del repositorio.

Los reportes incluyen archivo, servicio, línea inicial/final del bloque, evidencia completa, categorías, CWE orientativo y recomendación de remediación. La ubicación corresponde al bloque analizado. La confianza es una puntuación del clasificador, no una probabilidad calibrada de explotación.

## Reproducción completa

```powershell
.venv\Scripts\python.exe scripts/run_pipeline.py
```

El comando ejecuta los cinco notebooks con un kernel real. Cada notebook llama el script de su fase, produce salidas y guarda gráficos. Después genera los reportes demo, ejecuta las pruebas QA y actualiza el PDF. El pipeline se detiene ante cualquier fallo. Jupyter necesita permisos para conexiones locales y su configuración de usuario.

Para ejecutar las fases sin Jupyter:

```powershell
.venv\Scripts\python.exe scripts/01_generate_dataset.py
.venv\Scripts\python.exe scripts/02_explore_eda.py
.venv\Scripts\python.exe scripts/03_modify_pipeline.py
.venv\Scripts\python.exe scripts/04_train_models.py
.venv\Scripts\python.exe scripts/05_assess_models.py
.venv\Scripts\python.exe scripts/06_assess_external.py
```

`build_notebooks.py` sin `--execute` crea notebooks sin salidas. No debe emplearse para sustituir notebooks ejecutados en la entrega. Los notebooks también se pueden ejecutar manualmente en orden, usando el entorno instalado.

## Datos y evaluación

- `data/raw/dataset_vulnerabilidades.csv`: corpus sintético etiquetado; no se presenta como extraído de NIST SARD ni OWASP Benchmark.
- El dataset incluye `REC-0592` como vulnerable con referencia A08:2025/CWE-502. Su categoría está fuera de las clases entrenadas; el manifiesto y Assess distinguen esta limitación de la detección binaria.
- `data/processed/{train,val,test}.csv`: familias completas y disjuntas de plantilla/lenguaje/variante. Objetivo aproximado 60/20/20 de registros; familias indivisibles.
- `data/processed/dataset_manifest.json`: semilla, política, hashes y controles de calidad.
- `data/diccionario_datos.md`: campos, supuestos de etiquetado y trazabilidad al generador.
- `models/`: ganador serializado y comparación de cinco configuraciones; selección solo con validación.
- `evaluation/external/`: snapshots parciales originales de VAmPI y NodeGoat, commits, licencias, hashes y 12 referencias etiquetadas. Excluidos del corpus sintético y del ajuste.
- `data/processed/assessment_results.json`: métricas y errores en test sintético.
- `data/processed/external_assessment.json`: métricas externas por fragmento, proyecto y ubicación CLI. Las alertas fuera de rangos anotados quedan sin adjudicar.

Los snapshots ya están incluidos y se verifican por hash. No se necesita red durante el pipeline. Para volver a obtener exactamente las fuentes fijadas: `python scripts/fetch_external_projects.py`. `build_external_manifest.py` reconstruye los rangos y referencias del protocolo; no aprende etiquetas del modelo. Las etiquetas de la evaluación corresponden a VAmPI con `vuln=True` y a NodeGoat vulnerable upstream.

## Pruebas y entregables

```powershell
.venv\Scripts\python.exe -m unittest discover -s tests -v
```

Las pruebas verifican pérdida del prefijo, bloques cortos y ubicaciones, funciones arrow, configuraciones, umbral, opciones inválidas, reportes reales, reproducción del dataset y separación de familias. Resultados de la ejecución completa: `reportes/pruebas_qa.txt`.

Entregables: dataset etiquetado, cinco notebooks ejecutados, modelo serializado, CLI, reportes JSON/HTML demo y externos, métricas, informe PDF en `docs/Informe_Tecnico_VulnMiner_ESPE.pdf` y evidencia de consola. `scripts/build_technical_report.py` genera el informe desde los resultados vigentes.

## Demostración funcional

1. Instalar dependencias y paquete editable.
2. Ejecutar el comando de escaneo de la sección anterior.
3. Abrir `reportes/analisis.html` y comprobar evidencia, ubicación y remediación; contrastar `analisis.json`.
4. Revisar el notebook Assess y las métricas externas, incluidos falsos positivos y negativos.
5. Mostrar el modelo y los metadatos para explicar qué decisión proviene del aprendizaje supervisado.

`demo-microservicios/` es un conjunto de fuentes para demostrar el escaneo estático. No constituye una aplicación desplegable; no hace falta ejecutar Docker ni las aplicaciones vulnerables para esta demostración.

## Limitaciones

El corpus sintético comparte conceptos entre familias y contiene supuestos didácticos. No hay análisis interprocedural, pruebas dinámicas, base de CVE actualizada ni inventario de despliegue. El análisis léxico puede confundir controles seguros, comentarios o ramas alternativas. Las categorías no evaluadas son A06, A08, A09 de 2025 y API5, API6, API9, API10 de 2023. La evaluación no certifica seguridad de sistemas completos.

Referencias: [OWASP Top 10:2025](https://top10.owasp.org/2025/), [OWASP API Security 2023](https://owasp.org/API-Security/editions/2023/en/0x11-t10/), [VAmPI](https://github.com/erev0s/VAmPI), [NodeGoat](https://github.com/OWASP/NodeGoat). Las licencias de terceros se conservan junto con los snapshots.
