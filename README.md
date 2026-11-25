# VulnMiner — Minería de Datos Aplicada a la Clasificación de Vulnerabilidades en Microservicios

**Universidad de las Fuerzas Armadas ESPE**  
Departamento de Ciencias de la Computación — Carrera de Ingeniería en Software  
Asignatura: Desarrollo de Software Seguro — Laboratorio 1  
Docente: Prof. Geovanny Cudco  
Estudiante: Luis Alejandro Montufar Calvache  

## Descripción
**VulnMiner** es una herramienta inteligente ejecutable por línea de comandos (CLI) desarrollada bajo la metodología **SEMMA** (*Sample, Explore, Modify, Model, Assess*). Integra un modelo de aprendizaje supervisado multietiqueta entrenado sobre código fuente y configuraciones de microservicios (Python, Java, JavaScript, TypeScript, YAML, Dockerfile y manifiestos de dependencias) para identificar y clasificar posibles vulnerabilidades conforme a **OWASP Top 10:2025** y **OWASP API Security Top 10:2023**, sin depender de LLMs ni reentrenar en tiempo de ejecución.

## Estructura del Repositorio
- `data/`: Dataset etiquetado (`dataset_vulnerabilidades.csv`), particiones independientes (`train.csv`, `val.csv`, `test.csv`), tabla `cwe_owasp_mapping.csv`, catálogo oficial `owasp_catalog.json` y `diccionario_datos.md`.
- `notebooks/`: 5 Jupyter Notebooks ejecutados correspondientes a cada fase SEMMA (`01_SEMMA_Sample.ipynb` a `05_SEMMA_Assess.ipynb`).
- `scripts/`: Scripts reproducibles para generación de datos, EDA, transformación, entrenamiento, evaluación y generación de notebooks.
- `src/vulnminer/`: Paquete Python de la herramienta CLI (`catalog.py`, `features.py`, `models.py`, `scanner.py`, `reporter.py`, `cli.py`).
- `models/`: Modelo ganador serializado (`vulnminer_model.pkl.gz`) y metadatos experimentales (`model_metadata.json`).
- `demo-microservicios/`: Proyecto de microservicios independiente (no utilizado en entrenamiento) con NestJS/TypeScript, Spring Boot/Java, FastAPI/Python, Express/JavaScript, Docker y YAML.
- `reportes/`: Reportes de seguridad generados (`analisis.json`, `analisis.html` y `consola_salida.txt`).
- `docs/`: Gráficos de alta resolución (`figures/`) e informe técnico en PDF (`Informe_Tecnico_VulnMiner_ESPE.pdf`).

## Instalación
```bash
pip install -r requirements.txt
pip install -e . --no-build-isolation
```

## Ejecución de la CLI
Desde el directorio raíz del proyecto de microservicios que se desea analizar:
```bash
cd demo-microservicios
vulnminer scan . \
  --standards owasp2025,api2023 \
  --format json,html \
  --output ../reportes
```
También puede ejecutarse sin instalación global mediante:
```bash
PYTHONPATH=../src python3 -m vulnminer.cli scan . --standards owasp2025,api2023 --format json,html --output ../reportes
```

## Reproducción Completa del Pipeline SEMMA
```bash
python3 scripts/01_generate_dataset.py
python3 scripts/02_explore_eda.py
python3 scripts/03_modify_pipeline.py
python3 scripts/04_train_models.py
python3 scripts/05_assess_models.py
python3 scripts/build_notebooks.py
```
