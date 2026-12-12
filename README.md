# VulnMiner ESPE

VulnMiner is a command-line academic prototype that uses supervised learning to flag possible vulnerabilities in microservice source code and configuration. This repository is Diana Carolina Guerra Coronel's professional portfolio copy of a group project developed at Universidad de las Fuerzas Armadas ESPE.

## Project Overview

The CLI scans local files and produces JSON and HTML reports with source locations, evidence, estimated confidence, OWASP categories, indicative CWE mappings, and remediation guidance. It examines API routes and OpenAPI definitions statically.

## Objectives

- Evaluate whether a supervised model can identify security-relevant patterns in code and configuration.
- Compare three model families on a documented synthetic dataset and measure transfer to external examples.
- Make the data, model selection, assessment, and reporting steps reproducible.

## Key Features

- Static analysis of Python, Java, JavaScript, TypeScript, structured configuration, and Docker-related files.
- Separate binary risk detection and multilabel classification across OWASP web and API categories.
- Findings linked to services, files, and source block ranges for human review.
- A bundled trained model, five executed notebooks, frozen evaluation data, and automated tests.

## Architecture and Workflow

```mermaid
flowchart LR
    A[Local source and configuration] --> B[File discovery and source blocks]
    B --> C[Text and static features]
    C --> D[Supervised model]
    D --> E[Findings and source evidence]
    E --> F[JSON and HTML reports]
```

Features combine TF-IDF text signals, static indicators, and language encoding. The CLI preserves the original source ranges and uses the trained pipeline for predictions. The confidence score is a classifier score and has no calibration as an exploitation probability.

## SEMMA Methodology

| Phase | Work performed |
| --- | --- |
| Sample | Generate and label synthetic records, then partition by source family. |
| Explore | Measure class balance, language coverage, and feature distributions. |
| Modify | Fit the text vocabulary and feature transformations on the training partition. |
| Model | Train five configurations and select the model and thresholds using validation data. |
| Assess | Score held-out synthetic families and evaluate a separate external sample. |

The [executed notebooks](notebooks/) record the five phases. See the [SAS SEMMA reference](https://support.sas.com/documentation/cdl/en/emcs/66392/HTML/default/n0pejm83csbja4n1xueveo2uoujy.htm).

## Dataset and Data Quality

The [synthetic dataset](data/raw/dataset_vulnerabilidades.csv) contains **1,069 labeled records**, with **729 vulnerable** and **340 non-vulnerable** examples. Records carry generator and label provenance. The split keeps entire template families together, and the quality checks verify unique IDs, zero normalized duplicates, and zero shared families across partitions. See the [data dictionary](data/diccionario_datos.md) and [dataset manifest](data/processed/dataset_manifest.json).

A deserialization case, `REC-0592`, contributes to binary evaluation. Its reference category, A08:2025, falls outside the trained multilabel classes. The frozen [external evaluation set](evaluation/external/cases.json) covers 12 annotated fragments from VAmPI and NodeGoat and is held out from training and model selection.

## Machine Learning Models

The project compares L2 logistic regression, a linear support vector machine, and random forest across five configurations. The selected model is **L2 logistic regression with C = 2.0**. The [model metadata](models/model_metadata.json) records the comparison, selection, and dataset provenance.

## OWASP and CWE Classification

The model evaluates 13 categories across [OWASP Top 10:2025](https://top10.owasp.org/2025/) and [OWASP API Security Top 10:2023](https://api-security.owasp.org/editions/2023/en/0x11-t10/). It reports A06, A08, and A09 of 2025 and API5, API6, API9, and API10 of 2023 as unevaluated. The [coverage catalog](data/owasp_catalog.json) lists the full scope. Indicative [CWE](https://cwe.mitre.org/) identifiers describe related weakness types. See the [CWE mapping](data/cwe_owasp_mapping.csv).

## Installation

From the repository root, create a virtual environment and install the package in editable mode so it can find the bundled model. The package declares Python 3.10 or later. The pinned reference environment targets CPython 3.14 on Windows x64.

```powershell
python -m venv .venv
.venv\Scripts\python.exe -m pip install --upgrade "pip>=26.2"
.venv\Scripts\python.exe -m pip install -r requirements-dev.txt
.venv\Scripts\python.exe -m pip install -e . --no-build-isolation
```

On Linux or macOS, use `.venv/bin/python` and `.venv/bin/vulnminer`. To reproduce the pinned reference environment on a compatible platform, install [requirements-lock.txt](requirements-lock.txt) in place of `requirements-dev.txt` before installing the editable package.

On Windows, use a short checkout or virtual environment path if Python package installation hits the system path-length limit.

## Usage

```powershell
.venv\Scripts\vulnminer.exe scan demo-microservicios --standards owasp2025,api2023 --format json,html --output local-reports
```

This reads the demo as data and writes `local-reports/analisis.json` and `local-reports/analisis.html`. Paths in JSON findings are relative to the scanned directory, represented by `root_path: "."`. To scan a different directory, supply its path as the first argument to `scan`. Run `vulnminer scan --help` for supported options. Example outputs are in [reportes](reportes/).

## Testing and Reproducibility

```powershell
.venv\Scripts\python.exe -m unittest discover -s tests -v
```

The repository includes [evidence of 13 passing tests](reportes/pruebas_qa.txt). The tests cover source positions, CLI options and reports, dataset reproduction, split separation, dataset and model provenance, frozen external sources, and recorded notebook execution.

The bundled model is sufficient for scanning and testing. To rebuild the academic deliverables, run `.venv\Scripts\python.exe scripts/run_pipeline.py` from a separate checkout where generated files can be replaced. This command executes the notebooks with a local Jupyter kernel, retrains the model, regenerates reports, runs the test suite, and builds the technical PDF. The checked-in external snapshots are verified by hash and allow the pipeline to run offline after dependency installation.

## Results

<!-- RESULTS_START -->
The synthetic dataset contains **1,069 records**, including **340 non-vulnerable examples**. The training, validation, and test partitions contain **637**, **230**, and **202** records, respectively.

The selected model is **Logistic Regression (L2, C=2.0)**. On the held-out synthetic test set, binary F1 is **0.96** and multilabel macro F1 is **0.7645**.

External binary F1 is **0.7778**. Macro F1 across externally supported OWASP categories is **0.0**.
<!-- RESULTS_END -->

See the [synthetic assessment](data/processed/assessment_results.json) and [external assessment](data/processed/external_assessment.json) for denominators, confusion counts, and per-category results.

## Limitations

This is an academic prototype with a synthetic training corpus. Static lexical features may miss context across functions and files. The CLI sends no HTTP requests, performs no dynamic validation, and cannot confirm exploitation. Its findings require human review. The external evaluation covers only 12 selected fragments across two educational applications, and its negative labels apply to the annotated context. These results do not validate the tool for use as the sole production security control.

## Security Considerations

- Treat the demo sources, synthetic snippets, and frozen external fragments as input data. Some are intentionally vulnerable, and the scanner does not require Docker or running any of the sample services.
- Use the bundled model or another artifact from a trusted source. Python pickle can execute code during deserialization. [Python pickle documentation](https://docs.python.org/3/library/pickle.html)
- Review generated reports before sharing them. Reports contain source evidence from the scanned target and may reproduce sensitive values present in that code.

## Authors and Contributions

The academic project was developed by **Diana Carolina Guerra Coronel**, **Luis Alejandro Montufar Calvache**, **Paúl Moreno**, and **Leonel Tipán**.

Diana contributed to building and labeling the dataset, preparing training data, and building and training the supervised model. The [academic report](docs/Informe_Overleaf/main.pdf) records the team's original attribution.

## Academic Context and References

The team developed VulnMiner for the Desarrollo de Software Seguro course at Universidad de las Fuerzas Armadas ESPE, taught by Prof. Geovanny Cudco. This portfolio copy preserves the academic work and the original report credits.

The synthetic corpus was generated for the course. The external evaluation uses pinned source excerpts from VAmPI under MIT and NodeGoat under Apache 2.0. The repository retains their original license texts and records the file hashes and upstream commits in the [source manifest](evaluation/external/sources.json). [VAmPI license](https://github.com/erev0s/VAmPI/blob/f16052dce83f05847133ec98f01c5193a41de7d8/LICENSE) · [NodeGoat license](https://github.com/OWASP/NodeGoat/blob/c5cb68a7084e4ae7dcc60e6a98768720a81841e8/LICENSE)

The group project has no repository-wide license. The third-party licenses apply to their respective materials.
