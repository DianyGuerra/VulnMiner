"""Fase 3 SEMMA (Modify): Limpieza, normalización de etiquetas y construcción de la matriz de características."""

from __future__ import annotations

import json
import sys
from pathlib import Path

import numpy as np
import pandas as pd
from scipy import sparse

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

from vulnminer.catalog import EVALUATED_LABELS
from vulnminer.features import VulnerabilityFeaturePipeline
from vulnminer.data_quality import validate_partitions


def encode_multilabel(df: pd.DataFrame, label_names: list[str]) -> np.ndarray:
    Y = np.zeros((len(df), len(label_names)), dtype=np.int32)
    idx_map = {lbl: j for j, lbl in enumerate(label_names)}
    for i, raw in enumerate(df["labels"].fillna("")):
        for lbl in str(raw).split(";"):
            lbl = lbl.strip()
            if lbl in idx_map:
                Y[i, idx_map[lbl]] = 1
    return Y


def clean_frame(df: pd.DataFrame) -> pd.DataFrame:
    df = df.copy()
    df["code"] = df["code"].fillna("").astype(str).str.strip()
    df["language"] = df["language"].fillna("config").astype(str).str.lower().str.strip()
    df["labels"] = df["labels"].fillna("").astype(str).str.strip()
    df = df[df["code"] != ""].drop_duplicates(subset=["code"]).reset_index(drop=True)
    return df


def main() -> None:
    proc_dir = ROOT / "data" / "processed"
    train_df = clean_frame(pd.read_csv(proc_dir / "train.csv"))
    val_df = clean_frame(pd.read_csv(proc_dir / "val.csv"))
    test_df = clean_frame(pd.read_csv(proc_dir / "test.csv"))
    quality = validate_partitions(pd.concat([train_df, val_df, test_df]).fillna("").to_dict("records"))

    # Verificar ausencia total de solapamiento de proyectos o fragmentos entre particiones
    train_projs = set(train_df["project_origin"])
    val_projs = set(val_df["project_origin"])
    test_projs = set(test_df["project_origin"])
    assert train_projs.isdisjoint(val_projs), "Fuga de proyectos entre train y val"
    assert train_projs.isdisjoint(test_projs), "Fuga de proyectos entre train y test"
    assert val_projs.isdisjoint(test_projs), "Fuga de proyectos entre val y test"

    pipeline = VulnerabilityFeaturePipeline(max_tfidf_features=1800, min_df=2)
    X_train = pipeline.fit_transform(train_df["code"], train_df["language"])
    X_val = pipeline.transform(val_df["code"], val_df["language"])
    X_test = pipeline.transform(test_df["code"], test_df["language"])

    sparse.save_npz(proc_dir / "X_train.npz", X_train)
    sparse.save_npz(proc_dir / "X_val.npz", X_val)
    sparse.save_npz(proc_dir / "X_test.npz", X_test)

    np.save(proc_dir / "y_train_bin.npy", train_df["is_vulnerable"].to_numpy(dtype=np.int32))
    np.save(proc_dir / "y_val_bin.npy", val_df["is_vulnerable"].to_numpy(dtype=np.int32))
    np.save(proc_dir / "y_test_bin.npy", test_df["is_vulnerable"].to_numpy(dtype=np.int32))

    np.save(proc_dir / "Y_train_multi.npy", encode_multilabel(train_df, EVALUATED_LABELS))
    np.save(proc_dir / "Y_val_multi.npy", encode_multilabel(val_df, EVALUATED_LABELS))
    np.save(proc_dir / "Y_test_multi.npy", encode_multilabel(test_df, EVALUATED_LABELS))

    summary = {
        **pipeline.get_feature_summary(),
        "train_shape": list(X_train.shape),
        "val_shape": list(X_val.shape),
        "test_shape": list(X_test.shape),
        "train_projects": sorted(train_projs),
        "val_projects": sorted(val_projs),
        "test_projects": sorted(test_projs),
        "zero_project_leakage": True,
        "partition_quality": quality,
        "class_imbalance_strategy": "Ponderación inversa balanceada por clase (w_c = N / (2 * N_c)) + ajuste de umbrales por etiqueta en validación.",
    }
    with (proc_dir / "feature_matrix_summary.json").open("w", encoding="utf-8") as f:
        json.dump(summary, f, indent=2, ensure_ascii=False)

    print("Fase Modify completada.")
    print(f"X_train: {X_train.shape} | X_val: {X_val.shape} | X_test: {X_test.shape}")
    print(f"Total características: {summary['total_features']} (TF-IDF={summary['tfidf_vocab_size']}, Estáticas={summary['static_feature_count']}, Lenguaje={summary['language_onehot_count']})")


if __name__ == "__main__":
    main()
