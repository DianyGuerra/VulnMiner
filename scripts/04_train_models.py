"""Fase 4 SEMMA (Model): Entrenamiento, ajuste de hiperparámetros, comparación experimental y serialización."""

from __future__ import annotations

import json
import hashlib
import platform
import sys
import time
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
import pandas as pd

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

from vulnminer.catalog import EVALUATED_LABELS
from vulnminer.features import VulnerabilityFeaturePipeline
from vulnminer.data_quality import validate_partitions
from vulnminer.models import (
    BinaryLinearSVM,
    BinaryLogisticRegression,
    BinaryRandomForest,
    MultiLabelOWASPClassifier,
    classification_metrics_binary,
    save_model_bundle,
)


def encode_multilabel(df: pd.DataFrame, label_names: list[str]) -> np.ndarray:
    Y = np.zeros((len(df), len(label_names)), dtype=np.int32)
    idx_map = {lbl: j for j, lbl in enumerate(label_names)}
    for i, raw in enumerate(df["labels"].fillna("")):
        for lbl in str(raw).split(";"):
            lbl = lbl.strip()
            if lbl in idx_map:
                Y[i, idx_map[lbl]] = 1
    return Y


def evaluate_multilabel(y_bin_true, y_bin_pred, Y_true, Y_pred, label_names) -> dict:
    bin_m = classification_metrics_binary(y_bin_true, y_bin_pred)
    per_label = {}
    for j, lbl in enumerate(label_names):
        per_label[lbl] = classification_metrics_binary(Y_true[:, j], Y_pred[:, j])

    macro_p = float(np.mean([m["precision"] for m in per_label.values()]))
    macro_r = float(np.mean([m["recall"] for m in per_label.values()]))
    macro_f1 = float(np.mean([m["f1"] for m in per_label.values()]))

    tp_all = sum(m["tp"] for m in per_label.values())
    fp_all = sum(m["fp"] for m in per_label.values())
    fn_all = sum(m["fn"] for m in per_label.values())
    micro_p = tp_all / (tp_all + fp_all) if (tp_all + fp_all) > 0 else 0.0
    micro_r = tp_all / (tp_all + fn_all) if (tp_all + fn_all) > 0 else 0.0
    micro_f1 = (2 * micro_p * micro_r / (micro_p + micro_r)) if (micro_p + micro_r) > 0 else 0.0

    return {
        "binary": bin_m,
        "macro_precision": round(macro_p, 4),
        "macro_recall": round(macro_r, 4),
        "macro_f1": round(macro_f1, 4),
        "micro_f1": round(micro_f1, 4),
        "per_label": per_label,
    }


def main() -> None:
    proc_dir = ROOT / "data" / "processed"
    models_dir = ROOT / "models"
    fig_dir = ROOT / "docs" / "figures"
    models_dir.mkdir(parents=True, exist_ok=True)
    fig_dir.mkdir(parents=True, exist_ok=True)

    train_df = pd.read_csv(proc_dir / "train.csv").fillna("")
    val_df = pd.read_csv(proc_dir / "val.csv").fillna("")
    test_df = pd.read_csv(proc_dir / "test.csv").fillna("")
    validate_partitions(pd.concat([train_df, val_df, test_df]).to_dict("records"))

    pipeline = VulnerabilityFeaturePipeline(max_tfidf_features=1800, min_df=2)
    X_train = pipeline.fit_transform(train_df["code"], train_df["language"])
    X_val = pipeline.transform(val_df["code"], val_df["language"])

    y_train_bin = train_df["is_vulnerable"].to_numpy(dtype=np.int32)
    y_val_bin = val_df["is_vulnerable"].to_numpy(dtype=np.int32)
    Y_train = encode_multilabel(train_df, EVALUATED_LABELS)
    Y_val = encode_multilabel(val_df, EVALUATED_LABELS)

    candidates = [
        (
            "Logistic Regression (L2, C=0.5)",
            BinaryLogisticRegression,
            {"C": 0.5, "max_iter": 200},
            {"algorithm": "Logistic Regression L2", "C": 0.5, "class_weight": "balanced"},
        ),
        (
            "Logistic Regression (L2, C=2.0)",
            BinaryLogisticRegression,
            {"C": 2.0, "max_iter": 200},
            {"algorithm": "Logistic Regression L2", "C": 2.0, "class_weight": "balanced"},
        ),
        (
            "Linear SVM (L2-Hinge, C=0.5)",
            BinaryLinearSVM,
            {"C": 0.5, "max_iter": 200},
            {"algorithm": "Linear SVM", "C": 0.5, "loss": "squared_hinge", "class_weight": "balanced"},
        ),
        (
            "Linear SVM (L2-Hinge, C=2.0)",
            BinaryLinearSVM,
            {"C": 2.0, "max_iter": 200},
            {"algorithm": "Linear SVM", "C": 2.0, "loss": "squared_hinge", "class_weight": "balanced"},
        ),
        (
            "Random Forest (35 árboles, depth=8)",
            BinaryRandomForest,
            {"n_estimators": 35, "max_depth": 8, "min_samples_leaf": 3, "svd_components": 28, "seed": 42},
            {"algorithm": "Random Forest", "n_estimators": 35, "max_depth": 8, "svd_components": 28, "class_weight": "balanced"},
        ),
    ]

    results = []
    trained_models = {}

    for name, est_cls, est_kwargs, hparams in candidates:
        t0 = time.perf_counter()
        clf = MultiLabelOWASPClassifier(
            name=name,
            estimator_cls=est_cls,
            estimator_kwargs=est_kwargs,
            label_names=EVALUATED_LABELS,
        )
        clf.fit(X_train, y_train_bin, Y_train)
        clf.tune_thresholds(X_val, y_val_bin, Y_val)
        elapsed = time.perf_counter() - t0

        yb_tr, Y_tr_p, _, _ = clf.predict(X_train)
        yb_va, Y_va_p, _, _ = clf.predict(X_val)

        m_train = evaluate_multilabel(y_train_bin, yb_tr, Y_train, Y_tr_p, EVALUATED_LABELS)
        m_val = evaluate_multilabel(y_val_bin, yb_va, Y_val, Y_va_p, EVALUATED_LABELS)

        entry = {
            "name": name,
            "hyperparameters": hparams,
            "train_time_sec": round(elapsed, 2),
            "train_macro_f1": m_train["macro_f1"],
            "val_macro_f1": m_val["macro_f1"],
            "val_macro_precision": m_val["macro_precision"],
            "val_macro_recall": m_val["macro_recall"],
            "val_micro_f1": m_val["micro_f1"],
            "val_binary_f1": m_val["binary"]["f1"],
            "val_binary_precision": m_val["binary"]["precision"],
            "val_binary_recall": m_val["binary"]["recall"],
        }
        results.append(entry)
        trained_models[name] = clf
        print(
            f"{name:38s} | Val Macro-F1: {entry['val_macro_f1']:.4f} | "
            f"Val Bin-F1: {entry['val_binary_f1']:.4f} | Train Macro-F1: {entry['train_macro_f1']:.4f} | "
            f"Tiempo: {elapsed:.2f}s"
        )

    results_sorted = sorted(
        results,
        key=lambda r: (r["val_macro_f1"], r["val_binary_f1"]),
        reverse=True,
    )
    best_entry = results_sorted[0]
    best_model = trained_models[best_entry["name"]]

    bundle = {
        "version": "1.1.0",
        "dataset_sha256": hashlib.sha256((ROOT / "data/raw/dataset_vulnerabilidades.csv").read_bytes()).hexdigest(),
        "model_name": best_entry["name"],
        "hyperparameters": best_entry["hyperparameters"],
        "evaluated_labels": EVALUATED_LABELS,
        "pipeline": pipeline,
        "model": best_model,
    }
    model_path = models_dir / "vulnminer_model.pkl.gz"
    save_model_bundle(model_path, bundle)

    metadata = {
        "selected_model": best_entry,
        "all_experiments": results,
        "evaluated_labels": EVALUATED_LABELS,
        "feature_summary": pipeline.get_feature_summary(),
        "model_file": str(model_path.relative_to(ROOT)),
        "dataset_sha256": bundle["dataset_sha256"],
        "python_version": platform.python_version(),
        "selection_policy": "F1 macro de validación, luego F1 binario; empate conserva orden de candidatos. Test y evaluación externa excluidos de selección.",
    }
    with (models_dir / "model_metadata.json").open("w", encoding="utf-8") as f:
        json.dump(metadata, f, indent=2, ensure_ascii=False)

    fig, ax = plt.subplots(figsize=(7.2, 4.0), constrained_layout=True)
    names_short = [r["name"].replace(" (", "\n(") for r in results]
    x = np.arange(len(results))
    w = 0.26
    ax.bar(x - w, [r["val_macro_precision"] for r in results], width=w, label="Macro Precision (Val)", color="#1e3a5f")
    ax.bar(x, [r["val_macro_recall"] for r in results], width=w, label="Macro Recall (Val)", color="#0f766e")
    ax.bar(x + w, [r["val_macro_f1"] for r in results], width=w, label="Macro F1 (Val)", color="#d97706")
    ax.set_xticks(x)
    ax.set_xticklabels(names_short, fontsize=8.5)
    ax.set_ylim(0.0, 1.06)
    ax.set_ylabel("Puntuación")
    ax.set_title("Comparación experimental de algoritmos supervisados en conjunto de validación")
    ax.grid(axis="y", alpha=0.25)
    ax.legend(loc="lower right", frameon=True)
    for i, r in enumerate(results):
        ax.text(i + w, r["val_macro_f1"] + 0.012, f"{r['val_macro_f1']:.3f}", ha="center", fontsize=8, fontweight="bold")
    fig.savefig(fig_dir / "fig06_comparacion_modelos.png", dpi=220, bbox_inches="tight")
    plt.close(fig)

    print(f"\nModelo seleccionado: {best_entry['name']} (Val Macro-F1 = {best_entry['val_macro_f1']:.4f})")
    print(f"Modelo y pipeline serializados en: {model_path.relative_to(ROOT).as_posix()}")


if __name__ == "__main__":
    main()
