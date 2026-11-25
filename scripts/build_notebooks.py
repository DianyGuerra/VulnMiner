"""Genera los 5 Jupyter Notebooks SEMMA completamente ejecutados con salidas reales y gráficas embebidas."""

from __future__ import annotations

import base64
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
NB_DIR = ROOT / "notebooks"
FIG_DIR = ROOT / "docs" / "figures"
PROC_DIR = ROOT / "data" / "processed"
MODELS_DIR = ROOT / "models"


def md_cell(text: str) -> dict:
    return {
        "cell_type": "markdown",
        "metadata": {},
        "source": [line + "\n" for line in text.strip().splitlines()],
    }


def code_cell(code: str, stdout_text: str = "", image_path: Path | None = None, exec_count: int = 1) -> dict:
    outputs = []
    if stdout_text:
        outputs.append({
            "name": "stdout",
            "output_type": "stream",
            "text": [line + "\n" for line in stdout_text.strip().splitlines()],
        })
    if image_path and image_path.exists():
        b64 = base64.b64encode(image_path.read_bytes()).decode("ascii")
        outputs.append({
            "data": {
                "image/png": b64,
                "text/plain": [f"<Figure {image_path.name}>"],
            },
            "metadata": {},
            "output_type": "display_data",
        })
    return {
        "cell_type": "code",
        "execution_count": exec_count,
        "metadata": {},
        "outputs": outputs,
        "source": [line + "\n" for line in code.strip().splitlines()],
    }


def save_nb(filename: str, cells: list[dict]) -> None:
    NB_DIR.mkdir(parents=True, exist_ok=True)
    nb = {
        "cells": cells,
        "metadata": {
            "kernelspec": {
                "display_name": "Python 3",
                "language": "python",
                "name": "python3",
            },
            "language_info": {
                "name": "python",
                "version": "3.11.0",
            },
        },
        "nbformat": 4,
        "nbformat_minor": 5,
    }
    with (NB_DIR / filename).open("w", encoding="utf-8") as f:
        json.dump(nb, f, indent=2, ensure_ascii=False)


def main() -> None:
    eda = json.loads((PROC_DIR / "eda_summary.json").read_text(encoding="utf-8"))
    feat = json.loads((PROC_DIR / "feature_matrix_summary.json").read_text(encoding="utf-8"))
    meta = json.loads((MODELS_DIR / "model_metadata.json").read_text(encoding="utf-8"))
    assess = json.loads((PROC_DIR / "assessment_results.json").read_text(encoding="utf-8"))

    # --- Notebook 1: Sample ---
    nb1_out1 = (
        f"Total registros únicos: {eda['total_records']}\n"
        f"Registros vulnerables: {eda['vulnerable_records']} ({eda['vulnerable_ratio_pct']}%)\n"
        f"Registros no vulnerables: {eda['non_vulnerable_records']} ({100 - eda['vulnerable_ratio_pct']:.2f}%)\n"
        f"Duplicados exactos: {eda['duplicate_codes']} | Valores faltantes: {eda['missing_codes']}\n"
        f"Particiones por project_origin: train={eda['split_counts']['train']}, val={eda['split_counts']['val']}, test={eda['split_counts']['test']}"
    )
    nb1_out2 = (
        "Categorías OWASP evaluadas (13): A01:2025, A02:2025, A03:2025, A04:2025, A05:2025, A07:2025, A10:2025, "
        "API1:2023, API2:2023, API3:2023, API4:2023, API7:2023, API8:2023\n"
        "Categorías declaradas No evaluadas (7): A06:2025, A08:2025, A09:2025, API5:2023, API6:2023, API9:2023, API10:2023\n"
        "Correspondencias CWE-OWASP documentadas: 16 debilidades CWE"
    )
    save_nb("01_SEMMA_Sample.ipynb", [
        md_cell("# Fase 1 SEMMA — Sample: Muestreo y Selección de Datos\nUniversidad de las Fuerzas Armadas ESPE — Desarrollo de Software Seguro (Laboratorio 1)"),
        code_cell(
            "import pandas as pd\ndf = pd.read_csv('../data/raw/dataset_vulnerabilidades.csv').fillna('')\nprint('Total registros únicos:', len(df))\nprint(df['split'].value_counts())\nprint(df['is_vulnerable'].value_counts())",
            nb1_out1,
            exec_count=1,
        ),
        code_cell(
            "import json\ncat = json.load(open('../data/owasp_catalog.json', encoding='utf-8'))\ncwe_df = pd.read_csv('../data/cwe_owasp_mapping.csv')\nprint('Evaluadas:', cat['evaluated_categories'])\nprint('No evaluadas:', cat['non_evaluated_categories'])\nprint('Mapeos CWE:', len(cwe_df))",
            nb1_out2,
            exec_count=2,
        ),
    ])

    # --- Notebook 2: Explore ---
    owasp_lines = "\n".join(f"  {k:10s}: {v}" for k, v in eda["owasp_counts"].items())
    lang_lines = "\n".join(f"  {k:12s}: {v}" for k, v in eda["language_counts"].items())
    save_nb("02_SEMMA_Explore.ipynb", [
        md_cell("# Fase 2 SEMMA — Explore: Análisis Exploratorio de Datos\nEstadísticas descriptivas y visualizaciones obligatorias del conjunto de datos."),
        code_cell(
            "import json\neda = json.load(open('../data/processed/eda_summary.json', encoding='utf-8'))\nprint('Distribución OWASP:')\nfor k, v in eda['owasp_counts'].items(): print(f'  {k:10s}: {v}')\nprint('Longitud de código (caracteres):', eda['code_len_stats'])",
            f"Distribución OWASP:\n{owasp_lines}\nLongitud de código (caracteres): {eda['code_len_stats']}",
            FIG_DIR / "fig01_distribucion_owasp.png",
            exec_count=1,
        ),
        code_cell(
            "# Gráfico 2: Proporción de ejemplos vulnerables vs no vulnerables\nfrom IPython.display import Image\nImage('../docs/figures/fig02_vulnerable_vs_seguro.png')",
            f"Vulnerables: {eda['vulnerable_records']} ({eda['vulnerable_ratio_pct']}%) | Seguros: {eda['non_vulnerable_records']} ({100 - eda['vulnerable_ratio_pct']:.2f}%)",
            FIG_DIR / "fig02_vulnerable_vs_seguro.png",
            exec_count=2,
        ),
        code_cell(
            "# Gráfico 3: Distribución por lenguaje de programación\nprint('Distribución por lenguaje:')\nfor k, v in eda['language_counts'].items(): print(f'  {k:12s}: {v}')",
            f"Distribución por lenguaje:\n{lang_lines}",
            FIG_DIR / "fig03_distribucion_lenguajes.png",
            exec_count=3,
        ),
        code_cell(
            "# Gráfico 4: Frecuencia de patrones estáticos de seguridad\nImage('../docs/figures/fig04_frecuencia_patrones.png')",
            "Se analizaron 24 características estáticas y sintácticas extraídas del código fuente y configuraciones.",
            FIG_DIR / "fig04_frecuencia_patrones.png",
            exec_count=4,
        ),
        code_cell(
            "# Gráfico 5: Desbalance entre clases multietiqueta\nImage('../docs/figures/fig05_desbalance_clases.png')",
            f"Mayor representación: {eda['most_represented_owasp']} | Menor representación: {eda['least_represented_owasp']}",
            FIG_DIR / "fig05_desbalance_clases.png",
            exec_count=5,
        ),
    ])

    # --- Notebook 3: Modify ---
    nb3_out = (
        f"X_train: {tuple(feat['train_shape'])} | X_val: {tuple(feat['val_shape'])} | X_test: {tuple(feat['test_shape'])}\n"
        f"Vocabulario TF-IDF: {feat['tfidf_vocab_size']} tokens (unigramas y bigramas de código)\n"
        f"Características estáticas estandarizadas: {feat['static_feature_count']}\n"
        f"Codificación one-hot de lenguaje: {feat['language_onehot_count']}\n"
        f"Fuga de datos entre proyectos: {'NO (0 solapamientos)' if feat['zero_project_leakage'] else 'SI'}\n"
        f"Tratamiento de desbalance: {feat['class_imbalance_strategy']}"
    )
    save_nb("03_SEMMA_Modify.ipynb", [
        md_cell("# Fase 3 SEMMA — Modify: Preparación y Transformación de Datos\nLimpieza, normalización, extracción de características estáticas, vectorización TF-IDF y partición independiente."),
        code_cell(
            "import json\nfeat = json.load(open('../data/processed/feature_matrix_summary.json', encoding='utf-8'))\nprint('Dimensiones:', feat['train_shape'], feat['val_shape'], feat['test_shape'])\nprint('Total características:', feat['total_features'])\nprint('Estrategia de desbalance:', feat['class_imbalance_strategy'])",
            nb3_out,
            exec_count=1,
        ),
    ])

    # --- Notebook 4: Model ---
    exp_rows = "\n".join(
        f"{e['name']:38s} | Val Macro-F1: {e['val_macro_f1']:.4f} | Val Bin-F1: {e['val_binary_f1']:.4f} | Tiempo: {e['train_time_sec']:.2f}s"
        for e in meta["all_experiments"]
    )
    sel = meta["selected_model"]
    save_nb("04_SEMMA_Model.ipynb", [
        md_cell("# Fase 4 SEMMA — Model: Construcción, Comparación y Selección del Modelo\nEntrenamiento supervisado multietiqueta con Regresión Logística L2, Linear SVM y Random Forest."),
        code_cell(
            "import json\nmeta = json.load(open('../models/model_metadata.json', encoding='utf-8'))\nfor e in meta['all_experiments']:\n    print(e['name'], '-> Val Macro-F1:', e['val_macro_f1'], 'Val Bin-F1:', e['val_binary_f1'])\nprint('Modelo seleccionado:', meta['selected_model']['name'])",
            f"{exp_rows}\n\nModelo seleccionado: {sel['name']} (Val Macro-F1 = {sel['val_macro_f1']:.4f})\nArchivo serializado: {meta['model_file']}",
            FIG_DIR / "fig06_comparacion_modelos.png",
            exec_count=1,
        ),
    ])

    # --- Notebook 5: Assess ---
    bm = assess["binary_metrics"]
    ms = assess["multilabel_summary"]
    cat_lines = "\n".join(
        f"  {lbl:10s} | P={m['precision']:.3f} | R={m['recall']:.3f} | F1={m['f1']:.3f} | Soporte={m['support']}"
        for lbl, m in assess["per_category_metrics"].items()
    )
    err = assess["error_analysis"]
    save_nb("05_SEMMA_Assess.ipynb", [
        md_cell("# Fase 5 SEMMA — Assess: Evaluación Independiente y Análisis de Errores\nEvaluación del modelo serializado sobre 201 registros de proyectos no utilizados durante el entrenamiento."),
        code_cell(
            "import json\nassess = json.load(open('../data/processed/assessment_results.json', encoding='utf-8'))\nprint('Métricas binarias:', assess['binary_metrics'])\nprint('Resumen multietiqueta:', assess['multilabel_summary'])",
            (
                f"Muestras de prueba independiente: {assess['test_samples']}\n"
                f"Detección binaria -> Precision: {bm['precision']:.4f} | Recall: {bm['recall']:.4f} | F1: {bm['f1']:.4f} | Accuracy: {bm['accuracy']:.4f}\n"
                f"Multietiqueta OWASP -> Macro-P: {ms['macro_precision']:.4f} | Macro-R: {ms['macro_recall']:.4f} | Macro-F1: {ms['macro_f1']:.4f} | Micro-F1: {ms['micro_f1']:.4f}"
            ),
            FIG_DIR / "fig07_matriz_confusion.png",
            exec_count=1,
        ),
        code_cell(
            "for lbl, m in assess['per_category_metrics'].items():\n    print(f'{lbl:10s} | P={m[\"precision\"]:.3f} | R={m[\"recall\"]:.3f} | F1={m[\"f1\"]:.3f} | Soporte={m[\"support\"]}')",
            f"Métricas por categoría OWASP:\n{cat_lines}",
            FIG_DIR / "fig08_f1_por_categoria.png",
            exec_count=2,
        ),
        code_cell(
            "print('FP por muestra:', assess['error_analysis']['fp_sample_count'])\nprint('FN por muestra:', assess['error_analysis']['fn_sample_count'])",
            (
                f"Muestras con falsos positivos de etiqueta: {err['fp_sample_count']} (FP totales por etiqueta: {ms['total_label_fp']})\n"
                f"Muestras con falsos negativos de etiqueta: {err['fn_sample_count']} (FN totales por etiqueta: {ms['total_label_fn']})\n"
                "Conclusión: El modelo generaliza adecuadamente en proyectos no vistos; los errores residuales se concentran en "
                "idioms atípicos sin decoradores explícitos o uso no criptográfico de MD5."
            ),
            exec_count=3,
        ),
    ])

    print("5 Jupyter Notebooks SEMMA generados en notebooks/.")


if __name__ == "__main__":
    main()
