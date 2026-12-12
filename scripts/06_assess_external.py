"""Evaluación externa congelada: métricas por fragmento y detección por ubicación en CLI."""
from __future__ import annotations

import csv
import hashlib
import json
import sys
from pathlib import Path

import numpy as np

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
from vulnminer.data_quality import code_hash
from vulnminer.models import classification_metrics_binary, load_model_bundle
from vulnminer.scanner import scan_project
from vulnminer.reporter import write_html_report, write_json_report


def main():
    base = ROOT / "evaluation" / "external"
    sources = json.loads((base / "sources.json").read_text(encoding="utf-8"))
    reference = json.loads((base / "cases.json").read_text(encoding="utf-8"))
    reference_digest = hashlib.sha256((base / "cases.json").read_bytes()).hexdigest()
    for name, project in sources.items():
        for entry in project["files"]:
            actual = hashlib.sha256((base / name / entry["path"]).read_bytes()).hexdigest()
            if actual != entry["sha256"]:
                raise ValueError(f"Snapshot externo modificado: {name}/{entry['path']}")
    bundle = load_model_bundle(ROOT / "models/vulnminer_model.pkl.gz")
    labels = bundle["evaluated_labels"]
    with (ROOT / "data/raw/dataset_vulnerabilidades.csv").open(encoding="utf-8", newline="") as stream:
        training_hashes = {code_hash(row["code"]) for row in csv.DictReader(stream)}
    codes = []
    for case in reference["cases"]:
        lines = (base / case["project"] / case["file"]).read_text(encoding="utf-8").splitlines()
        snippet = "\n".join(lines[case["start_line"] - 1:case["end_line"]])
        if code_hash(snippet) in training_hashes:
            raise ValueError(f"Fragmento externo presente en dataset: {case['id']}")
        codes.append(snippet)
    X = bundle["pipeline"].transform(codes, [case["language"] for case in reference["cases"]])
    binary, multi, p_binary, _ = bundle["model"].predict(X)
    Y = np.array([[int(label in case["labels"]) for label in labels] for case in reference["cases"]])
    y = np.array([int(bool(case["labels"])) for case in reference["cases"]])
    per_label = {label: classification_metrics_binary(Y[:, j], multi[:, j]) for j, label in enumerate(labels)}
    supported = [label for label, metrics in per_label.items() if metrics["support"] > 0]
    projects, scans = {}, {}
    for project in sources:
        idx = [i for i, case in enumerate(reference["cases"]) if case["project"] == project]
        report = scan_project(base / project, ROOT / "models/vulnminer_model.pkl.gz", ["owasp2025", "api2023"])
        scans[project] = report
        out = ROOT / "reportes" / "externos" / project
        write_json_report(report, out / "analisis.json")
        write_html_report(report, out / "analisis.html")
        projects[project] = {"commit": sources[project]["commit"], "samples": len(idx),
                             "binary_metrics": classification_metrics_binary(y[idx], binary[idx]),
                             "scan_findings": len(report["findings"])}
    cases = []
    for i, case in enumerate(reference["cases"]):
        overlapping = [f for f in scans[case["project"]]["findings"]
                       if f["full_rel_path"].replace("\\", "/") == case["file"]
                       and f["line"] <= case["end_line"] and f["end_line"] >= case["start_line"]]
        found_labels = set(label for f in overlapping for label in f["label_probabilities"])
        cases.append({**case, "predicted_binary": int(binary[i]), "binary_confidence": round(float(p_binary[i]), 4),
                      "predicted_labels": [label for j, label in enumerate(labels) if multi[i, j]],
                      "cli_alert_at_location": bool(overlapping), "cli_labels_at_location": sorted(found_labels),
                      "cli_missing_labels": sorted(set(case["labels"]) - found_labels)})
    cli_y = np.array([int(c["cli_alert_at_location"]) for c in cases])
    result = {"model_name": bundle["model_name"], "model_sha256": hashlib.sha256((ROOT / "models/vulnminer_model.pkl.gz").read_bytes()).hexdigest(),
              "reference_sha256": reference_digest, "protocol": reference["protocol"], "scope": reference["scope"],
              "total_samples": len(cases), "binary_metrics": classification_metrics_binary(y, binary),
              "macro_f1_supported_categories": round(float(np.mean([per_label[label]["f1"] for label in supported])), 4),
              "supported_categories": supported, "per_category_metrics": per_label,
              "cli_binary_metrics_at_annotated_locations": classification_metrics_binary(y, cli_y),
              "cli_metrics_scope": "Solo los 12 rangos anotados; alertas fuera de esos rangos quedan sin adjudicar.",
              "projects": projects, "cases": cases,
              "limitations": ["Muestra pequeña y seleccionada de aplicaciones educativas; no estima rendimiento en producción.",
                              "Etiquetas negativas limitadas al alcance descrito; no certifican seguridad completa.",
                              "No se ajustan pesos, características ni umbrales con estos resultados."]}
    (ROOT / "data/processed/external_assessment.json").write_text(json.dumps(result, ensure_ascii=False, indent=2), encoding="utf-8")
    print("Evaluación externa:", result["binary_metrics"])
    print("CLI en ubicaciones anotadas:", result["cli_binary_metrics_at_annotated_locations"])


if __name__ == "__main__":
    main()
