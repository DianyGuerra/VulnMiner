"""Fase 5 SEMMA (Assess): Evaluación en conjunto de prueba independiente, matrices de confusión y análisis de errores."""

from __future__ import annotations

import json
import hashlib
import sys
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
import pandas as pd

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

from vulnminer.catalog import EVALUATED_LABELS
from vulnminer.models import classification_metrics_binary, load_model_bundle


def encode_multilabel(df: pd.DataFrame, label_names: list[str]) -> np.ndarray:
    Y = np.zeros((len(df), len(label_names)), dtype=np.int32)
    idx_map = {lbl: j for j, lbl in enumerate(label_names)}
    for i, raw in enumerate(df["labels"].fillna("")):
        for lbl in str(raw).split(";"):
            lbl = lbl.strip()
            if lbl in idx_map:
                Y[i, idx_map[lbl]] = 1
    return Y


def main() -> None:
    proc_dir = ROOT / "data" / "processed"
    fig_dir = ROOT / "docs" / "figures"
    fig_dir.mkdir(parents=True, exist_ok=True)

    bundle = load_model_bundle(ROOT / "models" / "vulnminer_model.pkl.gz")
    digest = hashlib.sha256((ROOT / "data/raw/dataset_vulnerabilidades.csv").read_bytes()).hexdigest()
    if bundle.get("dataset_sha256") != digest:
        raise ValueError("El modelo no corresponde al dataset actual; vuelva a entrenar")
    pipeline = bundle["pipeline"]
    model = bundle["model"]
    label_names = bundle["evaluated_labels"]

    test_df = pd.read_csv(proc_dir / "test.csv").fillna("")
    X_test = pipeline.transform(test_df["code"], test_df["language"])
    y_test_bin = test_df["is_vulnerable"].to_numpy(dtype=np.int32)
    Y_test = encode_multilabel(test_df, label_names)

    y_bin_pred, Y_pred, p_bin, p_multi = model.predict(X_test)

    bin_metrics = classification_metrics_binary(y_test_bin, y_bin_pred)
    per_label = {}
    for j, lbl in enumerate(label_names):
        per_label[lbl] = classification_metrics_binary(Y_test[:, j], Y_pred[:, j])

    macro_p = round(float(np.mean([m["precision"] for m in per_label.values()])), 4)
    macro_r = round(float(np.mean([m["recall"] for m in per_label.values()])), 4)
    macro_f1 = round(float(np.mean([m["f1"] for m in per_label.values()])), 4)

    tp_all = sum(m["tp"] for m in per_label.values())
    fp_all = sum(m["fp"] for m in per_label.values())
    fn_all = sum(m["fn"] for m in per_label.values())
    micro_p = round(tp_all / (tp_all + fp_all) if (tp_all + fp_all) > 0 else 0.0, 4)
    micro_r = round(tp_all / (tp_all + fn_all) if (tp_all + fn_all) > 0 else 0.0, 4)
    micro_f1 = round((2 * micro_p * micro_r / (micro_p + micro_r)) if (micro_p + micro_r) > 0 else 0.0, 4)

    # Análisis de falsos positivos y falsos negativos
    fp_cases = []
    fn_cases = []
    for i in range(len(test_df)):
        row = test_df.iloc[i]
        true_lbls = [lbl for j, lbl in enumerate(label_names) if Y_test[i, j] == 1]
        pred_lbls = [lbl for j, lbl in enumerate(label_names) if Y_pred[i, j] == 1]
        extra = sorted(set(pred_lbls) - set(true_lbls))
        missed = sorted(set(true_lbls) - set(pred_lbls))
        if extra:
            fp_cases.append({
                "id": row["id"],
                "language": row["language"],
                "project_origin": row["project_origin"],
                "true_labels": true_lbls,
                "reference_labels": list(filter(None, row["labels"].split(";"))),
                "pred_labels": pred_lbls,
                "false_positive_labels": extra,
                "code_preview": row["code"][:120].replace("\n", " "),
            })
        if missed:
            fn_cases.append({
                "id": row["id"],
                "language": row["language"],
                "project_origin": row["project_origin"],
                "true_labels": true_lbls,
                "reference_labels": list(filter(None, row["labels"].split(";"))),
                "pred_labels": pred_lbls,
                "false_negative_labels": missed,
                "code_preview": row["code"][:120].replace("\n", " "),
            })

    # Figura 7: Matriz de confusión binaria (Vulnerable vs No vulnerable)
    cm = np.array([
        [bin_metrics["tn"], bin_metrics["fp"]],
        [bin_metrics["fn"], bin_metrics["tp"]],
    ])
    fig, ax = plt.subplots(figsize=(5.4, 4.2), constrained_layout=True)
    im = ax.imshow(cm, cmap="Blues")
    ax.set_xticks([0, 1])
    ax.set_yticks([0, 1])
    ax.set_xticklabels(["Pred: Seguro", "Pred: Vulnerable"])
    ax.set_yticklabels(["Real: Seguro", "Real: Vulnerable"])
    ax.set_title("Matriz de confusión en prueba independiente (Detección binaria)")
    for i in range(2):
        for j in range(2):
            color = "white" if cm[i, j] > cm.max() * 0.5 else "#1e293b"
            ax.text(j, i, str(cm[i, j]), ha="center", va="center", fontsize=14, fontweight="bold", color=color)
    fig.colorbar(im, ax=ax, fraction=0.046, pad=0.04)
    fig.savefig(fig_dir / "fig07_matriz_confusion.png", dpi=220, bbox_inches="tight")
    plt.close(fig)

    # Figura 8: F1-score por categoría OWASP en prueba independiente
    fig, ax = plt.subplots(figsize=(7.0, 4.2), constrained_layout=True)
    f1_vals = [per_label[lbl]["f1"] for lbl in label_names]
    colors = ["#1e3a5f" if (lbl.startswith("A0") or lbl.startswith("A10")) else "#0f766e" for lbl in label_names]
    bars = ax.barh(label_names[::-1], f1_vals[::-1], color=colors[::-1], height=0.68)
    ax.set_xlim(0, 1.12)
    ax.set_xlabel("Medida F1 (Prueba independiente)")
    ax.set_title("Desempeño F1 por categoría OWASP en conjunto de prueba independiente")
    ax.axvline(macro_f1, color="#d97706", linestyle="--", linewidth=1.6, label=f"Macro F1 = {macro_f1:.3f}")
    for bar, v in zip(bars, f1_vals[::-1]):
        ax.text(v + 0.015, bar.get_y() + bar.get_height() / 2, f"{v:.3f}", va="center", fontsize=8.8, fontweight="bold")
    ax.legend(loc="lower right", frameon=True)
    fig.savefig(fig_dir / "fig08_f1_por_categoria.png", dpi=220, bbox_inches="tight")
    plt.close(fig)

    assessment = {
        "model_name": bundle["model_name"],
        "dataset_sha256": digest,
        "evaluation_scope": "Familias sintéticas no utilizadas en entrenamiento; no equivale a repositorios de producción",
        "test_samples": len(test_df),
        "multilabel_evaluated_categories": label_names,
        "non_evaluated_reference_cases": [
            {"id": row["id"], "reference_labels": list(filter(None, row["labels"].split(";"))),
             "non_evaluated_labels": sorted(set(filter(None, row["labels"].split(";"))) - set(label_names)),
             "predicted_labels": [lbl for j, lbl in enumerate(label_names) if Y_pred[i, j]],
             "binary_true": int(y_test_bin[i]), "binary_predicted": int(y_bin_pred[i])}
            for i, row in enumerate(test_df.to_dict("records"))
            if set(filter(None, row["labels"].split(";"))) - set(label_names)
        ],
        "binary_metrics": bin_metrics,
        "multilabel_summary": {
            "macro_precision": macro_p,
            "macro_recall": macro_r,
            "macro_f1": macro_f1,
            "micro_precision": micro_p,
            "micro_recall": micro_r,
            "micro_f1": micro_f1,
            "total_label_fp": fp_all,
            "total_label_fn": fn_all,
        },
        "per_category_metrics": per_label,
        "error_analysis": {
            "fp_sample_count": len(fp_cases),
            "fn_sample_count": len(fn_cases),
            "fp_examples": fp_cases[:8],
            "fn_examples": fn_cases[:8],
        },
    }
    with (proc_dir / "assessment_results.json").open("w", encoding="utf-8") as f:
        json.dump(assessment, f, indent=2, ensure_ascii=False)

    print("Evaluación independiente (Fase Assess) completada.")
    print(f"Binario -> Precision: {bin_metrics['precision']:.4f} | Recall: {bin_metrics['recall']:.4f} | F1: {bin_metrics['f1']:.4f} | Acc: {bin_metrics['accuracy']:.4f}")
    print(f"Multietiqueta -> Macro-P: {macro_p:.4f} | Macro-R: {macro_r:.4f} | Macro-F1: {macro_f1:.4f} | Micro-F1: {micro_f1:.4f}")
    print(f"Errores por etiqueta -> FP totales: {fp_all} | FN totales: {fn_all}")


if __name__ == "__main__":
    main()
