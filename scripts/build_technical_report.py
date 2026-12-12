"""Genera el informe PDF desde los artefactos vigentes, sin métricas escritas a mano."""
from __future__ import annotations

import hashlib
import json
from datetime import datetime
from pathlib import Path
from xml.sax.saxutils import escape

from reportlab.lib import colors
from reportlab.lib.enums import TA_CENTER
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.units import cm
from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle, Image, PageBreak

ROOT = Path(__file__).resolve().parents[1]


def load(path):
    return json.loads((ROOT / path).read_text(encoding="utf-8"))


def main():
    manifest = load("data/processed/dataset_manifest.json")
    eda = load("data/processed/eda_summary.json")
    features = load("data/processed/feature_matrix_summary.json")
    metadata = load("models/model_metadata.json")
    assess = load("data/processed/assessment_results.json")
    external = load("data/processed/external_assessment.json")
    demo = load("reportes/analisis.json")
    catalog = load("data/owasp_catalog.json")
    digest = hashlib.sha256((ROOT / "data/raw/dataset_vulnerabilidades.csv").read_bytes()).hexdigest()
    if any(item.get("dataset_sha256") != digest for item in [manifest, metadata, assess]):
        raise ValueError("Dataset, modelo y evaluación no pertenecen a la misma ejecución")
    model_digest = hashlib.sha256((ROOT / "models/vulnminer_model.pkl.gz").read_bytes()).hexdigest()
    if external['model_sha256'] != model_digest or demo['model_info']['model_sha256'] != model_digest:
        raise ValueError("Los reportes deben regenerarse con el modelo vigente")
    results = (
        f"The synthetic dataset contains **{eda['total_records']:,} records**, including "
        f"**{eda['non_vulnerable_records']:,} non-vulnerable examples**. "
        f"The training, validation, and test partitions contain **{features['train_shape'][0]:,}**, "
        f"**{features['val_shape'][0]:,}**, and **{features['test_shape'][0]:,}** records, respectively.\n\n"
        f"The selected model is **{metadata['selected_model']['name']}**. "
        f"On the held-out synthetic test set, binary F1 is **{assess['binary_metrics']['f1']}** "
        f"and multilabel macro F1 is **{assess['multilabel_summary']['macro_f1']}**.\n\n"
        f"External binary F1 is **{external['binary_metrics']['f1']}**. "
        f"Macro F1 across externally supported OWASP categories is **{external['macro_f1_supported_categories']}**."
    )
    readme = ROOT / 'README.md'
    content = readme.read_text(encoding='utf-8')
    start, end = '<!-- RESULTS_START -->', '<!-- RESULTS_END -->'
    prefix, rest = content.split(start, 1)
    _, suffix = rest.split(end, 1)
    readme.write_text(prefix + start + '\n' + results + '\n' + end + suffix, encoding='utf-8')
    styles = getSampleStyleSheet()
    styles.add(ParagraphStyle(name="SmallText", parent=styles["BodyText"], fontSize=8, leading=11))
    styles.add(ParagraphStyle(name="Cover", parent=styles["Title"], fontSize=22, leading=28, alignment=TA_CENTER))
    story = []

    def paragraph(text, style="BodyText"):
        story.append(Paragraph(escape(str(text)), styles[style]))
        story.append(Spacer(1, .18 * cm))

    def heading(text):
        paragraph(text, "Heading2")

    def table(rows, widths=None):
        wrapped = [[Paragraph(escape(str(cell)), styles["SmallText"]) for cell in row] for row in rows]
        obj = Table(wrapped, colWidths=widths, repeatRows=1, hAlign="LEFT")
        obj.setStyle(TableStyle([("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#dce8ef")),
                                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                                ("GRID", (0, 0), (-1, -1), .3, colors.lightgrey),
                                ("TOPPADDING", (0, 0), (-1, -1), 5), ("BOTTOMPADDING", (0, 0), (-1, -1), 5)]))
        story.append(obj)
        story.append(Spacer(1, .35 * cm))

    def figure(filename):
        image = Image(str(ROOT / "docs/figures" / filename))
        factor = min(16 * cm / image.imageWidth, 10 * cm / image.imageHeight)
        image.drawWidth = image.imageWidth * factor
        image.drawHeight = image.imageHeight * factor
        story.append(image)
        story.append(Spacer(1, .25 * cm))

    paragraph("UNIVERSIDAD DE LAS FUERZAS ARMADAS ESPE", "Heading1")
    paragraph("VulnMiner: clasificación supervisada de vulnerabilidades en microservicios", "Cover")
    paragraph("Informe técnico y validación QA - metodología SEMMA")
    paragraph("Asignatura: Desarrollo de Software Seguro | Docente: Prof. Geovanny Cudco")
    paragraph("Estudiante: Luis Alejandro Montufar Calvache")
    paragraph("Equipo del proyecto académico: Diana Carolina Guerra Coronel, Luis Alejandro Montufar Calvache, Paúl Moreno y Leonel Tipán.")
    paragraph("Generado: " + datetime.now().isoformat(timespec="seconds"))
    paragraph(f"Dataset sintético: {eda['total_records']} registros, {eda['non_vulnerable_records']} seguros. Modelo: {metadata['selected_model']['name']}. F1 macro en familias sintéticas reservadas: {assess['multilabel_summary']['macro_f1']}. F1 binario externo: {external['binary_metrics']['f1']} sobre {external['total_samples']} fragmentos. Estas mediciones no acreditan generalización a producción.")
    story.append(PageBreak())
    heading("1. Objetivo y arquitectura")
    paragraph("La herramienta identifica posibles vulnerabilidades observables en código fuente, rutas API y configuraciones de proyectos de microservicios. Soporta Python, Java, JavaScript y TypeScript, YAML, properties, Dockerfile y manifiestos. El análisis de API es estático; no envía solicitudes HTTP ni verifica explotación.")
    paragraph("Flujo: descubrir archivos y servicios -> conservar bloques y ubicaciones -> aplicar pipeline serializado -> clasificar mediante modelo supervisado -> exportar JSON, HTML y consola. El clasificador aprende pesos o árboles con datos etiquetados; las expresiones regulares se usan como atributos y evidencias. No se integran LLM ni analizadores externos como motor de decisión.")
    heading("2. Sample: procedencia, etiquetas y particiones")
    paragraph("El corpus de entrenamiento es sintético y controlado. No se atribuyen fragmentos a OWASP Benchmark, NIST SARD ni repositorios que no se hayan importado. Cada fila registra generador, familia, referencia al código generador, motivo de etiqueta y hash. Los negativos representan controles locales del ejemplo, no una certificación de seguridad de un sistema completo.")
    paragraph(manifest["split_policy"])
    table([["Partición", "Registros", "Seguros", "Familias"]] + [[name, entry['records'], entry['safe'], entry['families']] for name, entry in manifest['quality']['splits'].items()], [4*cm]*4)
    paragraph("Validaciones: mínimo 500 registros y 100 seguros; IDs únicos; ningún duplicado tras eliminar comentarios de línea completa y normalizar espacios; ninguna familia compartida entre particiones; todas las categorías evaluadas y negativos presentes en cada partición. Las referencias de categorías no entrenadas se conservan y se contabilizan explícitamente. Esto evita la repetición directa detectada anteriormente, pero no elimina la similitud conceptual entre familias sintéticas.")
    if manifest.get('non_evaluated_reference_records'):
        paragraph("Referencias incluidas en el dataset fuera de las clases entrenadas: " + "; ".join(f"{r['id']}: {r['labels']} / {r['cwe_id']}" for r in manifest['non_evaluated_reference_records']) + ". REC-0592 usa yaml.UnsafeLoader: deserialización insegura. Participa como vulnerable en detección binaria y permanece en test; las métricas multietiqueta solo puntúan las 13 clases evaluadas y no miden la capacidad de predecir A08.")
    paragraph("SHA-256 del dataset: " + digest, "SmallText")
    heading("3. Explore: distribución y desbalance")
    paragraph(f"Vulnerables: {eda['vulnerable_records']}. Seguros: {eda['non_vulnerable_records']}. Se calculan distribuciones de lenguajes, categorías, longitudes y señales estáticas. Las etiquetas OWASP pueden coexistir en una fila.")
    figure("fig01_distribucion_owasp.png")
    figure("fig03_distribucion_lenguajes.png")
    heading("4. Modify: transformación sin ajuste sobre prueba")
    paragraph(f"Pipeline: {features['tfidf_vocab_size']} atributos TF-IDF (unigramas y bigramas), {features['static_feature_count']} atributos estáticos estandarizados y {features['language_onehot_count']} de lenguaje. Total: {features['total_features']}. Vocabulario, IDF, medias y desviaciones se ajustan solo sobre train. Se aplican las mismas transformaciones a val y test.")
    paragraph(features['class_imbalance_strategy'])
    heading("5. Model: comparación y selección")
    paragraph("Se implementan Regresión Logística L2, SVM lineal squared-hinge y Random Forest CART con proyección SVD. Se entrenan cinco configuraciones bajo One-vs-Rest. La validación ajusta umbrales y selecciona el modelo; test y los proyectos externos no intervienen. Las puntuaciones de confianza son estimaciones del clasificador y no probabilidades de explotación calibradas.")
    table([["Modelo", "Train F1 macro", "Val F1 macro", "Val F1 binario"]] + [[r['name'], r['train_macro_f1'], r['val_macro_f1'], r['val_binary_f1']] for r in metadata['all_experiments']], [8*cm, 2.7*cm, 2.7*cm, 2.6*cm])
    paragraph("Seleccionado: " + metadata['selected_model']['name'])
    figure("fig06_comparacion_modelos.png")
    heading("6. Assess: familias sintéticas reservadas")
    bm = assess['binary_metrics']
    paragraph(f"Prueba: {assess['test_samples']} registros. Precisión {bm['precision']}, recall {bm['recall']}, F1 {bm['f1']}, exactitud {bm['accuracy']}. F1 macro multietiqueta {assess['multilabel_summary']['macro_f1']}. Estas métricas corresponden a familias sintéticas completas reservadas.")
    table([["Categoría", "Soporte", "Precisión", "Recall", "F1", "FP", "FN"]] + [[label, m['support'], m['precision'], m['recall'], m['f1'], m['fp'], m['fn']] for label, m in assess['per_category_metrics'].items()], [3*cm, 2*cm, 2.4*cm, 2.3*cm, 2.3*cm, 2*cm, 2*cm])
    figure("fig07_matriz_confusion.png")
    paragraph(f"Errores multietiqueta: {assess['multilabel_summary']['total_label_fp']} FP y {assess['multilabel_summary']['total_label_fn']} FN. Los ejemplos concretos están en data/processed/assessment_results.json, con categorías verdaderas, predichas y código. El resultado no permite deducir rendimiento en producción.")
    heading("7. Evaluación externa de proyectos desconocidos")
    paragraph(external['protocol'])
    paragraph(external['scope'])
    paragraph("VAmPI se interpreta con vuln=True. NodeGoat se evalúa en su variante vulnerable upstream. Se conservan archivos originales y licencias; no se ejecuta ninguna aplicación externa. Las etiquetas y motivos están en evaluation/external/cases.json, separados de las predicciones.")
    table([["Proyecto", "Fragmentos", "Precisión", "Recall", "F1"]] + [[name, r['samples'], r['binary_metrics']['precision'], r['binary_metrics']['recall'], r['binary_metrics']['f1']] for name, r in external['projects'].items()], [5*cm, 2.5*cm, 3*cm, 3*cm, 3*cm])
    paragraph("Métrica binaria externa agregada: " + json.dumps(external['binary_metrics'], ensure_ascii=False))
    paragraph(f"F1 macro de categorías externas con soporte: {external['macro_f1_supported_categories']}. Esta medición corresponde a la asignación OWASP, separada de la detección binaria de riesgo. El resultado revela limitaciones del corpus de entrenamiento y debe informarse junto con el F1 binario.")
    paragraph("Métrica CLI en ubicaciones anotadas: " + json.dumps(external['cli_binary_metrics_at_annotated_locations'], ensure_ascii=False))
    paragraph(external['cli_metrics_scope'])
    table([["Caso", "Referencia", "Predicción", "Etiquetas faltantes en CLI"]] + [[c['id'], ', '.join(c['labels']) or 'Sin vulnerabilidad observable', ', '.join(c['predicted_labels']) or 'Sin categoría', ', '.join(c['cli_missing_labels']) or '-'] for c in external['cases']], [2*cm, 4.5*cm, 5*cm, 5*cm])
    for name, r in external['projects'].items():
        paragraph(name + " commit: " + r['commit'], "SmallText")
    heading("8. CLI, reportes y demostración")
    paragraph("Desde la raíz: vulnminer scan demo-microservicios --standards owasp2025,api2023 --format json,html --output reportes. También puede cambiarse al directorio objetivo y usar vulnminer scan . después de instalar el paquete en modo editable.")
    paragraph("La demo es un conjunto de fuentes de microservicios para escaneo estático, no una distribución desplegable. El guion de demostración consiste en instalar, ejecutar el escaneo y revisar evidencias, categorías, líneas y recomendaciones. No requiere Docker ni ejecutar código vulnerable.")
    paragraph("Resultado de la demo: " + json.dumps(demo['summary'], ensure_ascii=False))
    paragraph("Los reportes incluyen ubicación inicial y final del bloque, evidencia completa, señales, CWE orientativo, categorías predichas y remediación. La línea corresponde al bloque, no necesariamente a una instrucción explotable. Los casos sin categoría suficiente se marcan pendientes. Todos son hallazgos potenciales que requieren confirmación.")
    heading("9. Cobertura OWASP y límites")
    table([["Estado", "Categorías"] , ["Evaluadas", ', '.join(catalog['evaluated_categories'])], ["No evaluadas", ', '.join(catalog['non_evaluated_categories'])]], [4*cm, 12.5*cm])
    paragraph("No existe seguimiento interprocedural, validación dinámica de autorización, inventario real de despliegues ni base de CVE actualizada. La extracción léxica puede confundir usos seguros y vulnerables y perder relaciones entre archivos. Las fuentes externas incluyen comentarios y ramas alternativas. La muestra externa es pequeña, seleccionada y educativa; se requiere ampliar corpus y revisión humana para uso operativo.")
    heading("10. Reproducción y QA")
    paragraph("Instalar requirements-dev.txt y el paquete editable. Ejecutar python scripts/run_pipeline.py. Los cinco notebooks se ejecutan con nbclient y un kernel real; cada uno llama el script de su fase. Después se generan reportes demo, se ejecuta unittest y se regenera este PDF. No hay descargas durante el pipeline; los snapshots externos ya están incluidos y se verifican por hash.")
    paragraph("Las pruebas cubren conservación del prefijo, bloques cortos, ubicaciones, funciones arrow, umbral de confianza, opciones inválidas, formatos de reporte, reproducción del dataset y separación de familias. Evidencia de ejecución: reportes/pruebas_qa.txt. La repetibilidad numérica depende de las versiones y plataforma; las duraciones y marcas de tiempo pueden variar.")
    heading("11. Fuentes y entregables")
    for url in ['https://top10.owasp.org/2025/', 'https://owasp.org/API-Security/editions/2023/en/0x11-t10/',
                'https://github.com/erev0s/VAmPI', 'https://github.com/OWASP/NodeGoat']:
        paragraph(url, "SmallText")
    paragraph("Entregables: repositorio Git; dataset y diccionario; notebooks ejecutados; modelo y metadatos; CLI; reportes demo y externos; métricas de prueba; referencias externas con licencias; pruebas automatizadas; informe PDF. Las referencias completas por archivo y commit están en evaluation/external/sources.json.")

    def footer(canvas, doc):
        canvas.saveState()
        canvas.setFont("Helvetica", 8)
        canvas.drawString(2*cm, 1.2*cm, "VulnMiner ESPE - Informe generado desde artefactos verificados")
        canvas.drawRightString(19*cm, 1.2*cm, str(doc.page))
        canvas.restoreState()
    path = ROOT / "docs/Informe_Tecnico_VulnMiner_ESPE.pdf"
    SimpleDocTemplate(str(path), pagesize=(21*cm, 29.7*cm), rightMargin=2*cm, leftMargin=2*cm,
                      topMargin=1.8*cm, bottomMargin=2*cm).build(story, onFirstPage=footer, onLaterPages=footer)
    print("Informe generado:", path.relative_to(ROOT).as_posix())


if __name__ == "__main__":
    main()
