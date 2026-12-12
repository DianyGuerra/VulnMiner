"""Construye notebooks SEMMA y opcionalmente los ejecuta con un kernel real.

Sin --execute las salidas están vacías. Nunca fabrica execution_count ni outputs.
"""
from __future__ import annotations

import argparse
from pathlib import Path

import nbformat
from nbclient import NotebookClient

ROOT = Path(__file__).resolve().parents[1]

BOOTSTRAP = '''from pathlib import Path
import sys, runpy, json
ROOT = Path.cwd()
if ROOT.name == 'notebooks':
    ROOT = ROOT.parent
sys.path.insert(0, str(ROOT / 'src'))
def phase(filename):
    module = runpy.run_path(str(ROOT / 'scripts' / filename))
    module['main']()
'''

PHASES = [
    ("01_SEMMA_Sample.ipynb", "Sample", "Generación y separación de familias completas",
     "El corpus es sintético. Una familia contiene las variaciones de una plantilla en un lenguaje y no representa un repositorio real. Los hashes normalizados y las familias deben ser disjuntos; se requieren 500 registros y 100 seguros.",
     "phase('01_generate_dataset.py')\nimport pandas as pd\ndf = pd.read_csv(ROOT / 'data/raw/dataset_vulnerabilidades.csv').fillna('')\nfrom vulnminer.data_quality import validate_partitions\nquality = validate_partitions(df.to_dict('records'))\nprint(json.dumps(quality, indent=2))\ndf.groupby(['split', 'is_vulnerable']).size()", []),
    ("02_SEMMA_Explore.ipynb", "Explore", "Distribuciones, desbalance y características",
     "Se calculan estadísticas desde el dataset generado. Los gráficos son descriptivos; el ajuste de características se realiza solo sobre entrenamiento.",
     "phase('02_explore_eda.py')\neda = json.loads((ROOT / 'data/processed/eda_summary.json').read_text(encoding='utf-8'))\nprint(json.dumps(eda, indent=2, ensure_ascii=False))",
     ["fig01_distribucion_owasp.png", "fig02_vulnerable_vs_seguro.png", "fig03_distribucion_lenguajes.png", "fig04_frecuencia_patrones.png", "fig05_desbalance_clases.png"]),
    ("03_SEMMA_Modify.ipynb", "Modify", "Validación y transformación",
     "El script valida familias y duplicados normalizados. Ajusta TF-IDF y estandarización exclusivamente sobre train y transforma val/test sin fit. Combina TF-IDF, 24 atributos estáticos y lenguaje one-hot. El desbalance se trata con pesos de clase.",
     "phase('03_modify_pipeline.py')\nsummary = json.loads((ROOT / 'data/processed/feature_matrix_summary.json').read_text(encoding='utf-8'))\nprint(json.dumps(summary, indent=2, ensure_ascii=False))", []),
    ("04_SEMMA_Model.ipynb", "Model", "Entrenamiento y comparación en validación",
     "Se entrena Regresión Logística L2, SVM lineal y Random Forest bajo One-vs-Rest. Los pesos se aprenden de train. Umbrales y selección usan val; test y repositorios externos no intervienen. El script invocado contiene implementaciones e hiperparámetros. Los tiempos medidos pueden variar.",
     "phase('04_train_models.py')\nmeta = json.loads((ROOT / 'models/model_metadata.json').read_text(encoding='utf-8'))\nimport pandas as pd\ndisplay(pd.DataFrame(meta['all_experiments']))\nprint('Seleccionado:', meta['selected_model']['name'])",
     ["fig06_comparacion_modelos.png"]),
    ("05_SEMMA_Assess.ipynb", "Assess", "Prueba sintética y evaluación externa congelada",
     "Se recarga el modelo serializado y se calculan métricas, confusión y errores sobre test. Luego se evalúan fragmentos de VAmPI y NodeGoat con commits, hashes y etiquetas fijadas antes de inferencia. La muestra externa pequeña no permite afirmar generalización a producción. Las aplicaciones externas no se ejecutan.",
     "phase('05_assess_models.py')\nphase('06_assess_external.py')\nfor filename in ['assessment_results.json', 'external_assessment.json']:\n    result = json.loads((ROOT / 'data/processed' / filename).read_text(encoding='utf-8'))\n    print(filename, result.get('binary_metrics'))\nprint('Análisis de errores:', json.loads((ROOT / 'data/processed/assessment_results.json').read_text(encoding='utf-8'))['error_analysis'])",
     ["fig07_matriz_confusion.png", "fig08_f1_por_categoria.png"]),
]


def build(execute=False):
    for filename, phase_name, title, rationale, code, figures in PHASES:
        cells = [nbformat.v4.new_markdown_cell(f"# SEMMA {phase_name}: {title}\n\n{rationale}"),
                 nbformat.v4.new_code_cell(BOOTSTRAP), nbformat.v4.new_code_cell(code)]
        for figure in figures:
            cells.append(nbformat.v4.new_code_cell(
                f"from IPython.display import Image, display\ndisplay(Image(filename=str(ROOT / 'docs/figures/{figure}')))"))
        nb = nbformat.v4.new_notebook(cells=cells)
        nb.metadata["kernelspec"] = {"display_name": "Python 3", "language": "python", "name": "python3"}
        path = ROOT / "notebooks" / filename
        path.parent.mkdir(exist_ok=True)
        if execute:
            print(f"Ejecutando {filename}", flush=True)
            try:
                NotebookClient(nb, timeout=900, kernel_name="python3",
                               resources={"metadata": {"path": str(ROOT)}}).execute()
            finally:
                nbformat.write(nb, path)
        else:
            nbformat.write(nb, path)
        nbformat.validate(nb)
        print(f"Guardado {filename}", flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--execute", action="store_true")
    build(parser.parse_args().execute)
