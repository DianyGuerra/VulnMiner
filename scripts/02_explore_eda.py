"""Fase 2 SEMMA (Explore): Análisis exploratorio de datos, estadísticas descriptivas y 5 visualizaciones obligatorias."""

from __future__ import annotations

import json
import sys
from collections import Counter
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
import pandas as pd

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

from vulnminer.catalog import EVALUATED_LABELS
from vulnminer.features import STATIC_FEATURE_NAMES, extract_static_features_single

plt.rcParams.update({
    "font.family": "DejaVu Sans",
    "font.size": 10,
    "axes.titlesize": 12,
    "axes.titleweight": "bold",
    "axes.edgecolor": "#cbd5e1",
    "axes.grid": True,
    "grid.alpha": 0.25,
})

PRIMARY = "#1e3a5f"
SECONDARY = "#0f766e"
ACCENT = "#d97706"
DANGER = "#b91c1c"
MUTED = "#64748b"


def main() -> None:
    df = pd.read_csv(ROOT / "data" / "raw" / "dataset_vulnerabilidades.csv").fillna("")
    fig_dir = ROOT / "docs" / "figures"
    fig_dir.mkdir(parents=True, exist_ok=True)

    # 1. Estadísticas descriptivas básicas
    n_total = len(df)
    n_dups = int(df["code"].duplicated().sum())
    n_missing = int((df["code"].str.strip() == "").sum())
    df["code_len"] = df["code"].str.len()
    df["line_count"] = df["code"].apply(lambda s: len(str(s).splitlines()))

    # Conteo por categoría OWASP
    label_counts: Counter[str] = Counter()
    for lbls in df["labels"]:
        if lbls:
            for lbl in str(lbls).split(";"):
                label_counts[lbl] += 1

    owasp_counts = {lbl: label_counts.get(lbl, 0) for lbl in EVALUATED_LABELS}

    # --- Gráfico 1: Distribución de categorías OWASP ---
    fig, ax = plt.subplots(figsize=(7.0, 4.2), constrained_layout=True)
    cats = list(owasp_counts.keys())
    vals = [owasp_counts[c] for c in cats]
    colors = [PRIMARY if c.startswith("A0") or c.startswith("A10") else SECONDARY for c in cats]
    bars = ax.barh(cats[::-1], vals[::-1], color=colors[::-1], height=0.68)
    ax.set_xlabel("Número de registros etiquetados")
    ax.set_title("Distribución de categorías OWASP Top 10:2025 y API Security Top 10:2023")
    for bar, v in zip(bars, vals[::-1]):
        ax.text(v + 3, bar.get_y() + bar.get_height() / 2, str(v), va="center", fontsize=9, fontweight="bold")
    ax.set_xlim(0, max(vals) * 1.16)
    from matplotlib.patches import Patch
    ax.legend(
        handles=[
            Patch(facecolor=PRIMARY, label="OWASP Top 10:2025"),
            Patch(facecolor=SECONDARY, label="OWASP API Security Top 10:2023"),
        ],
        loc="lower right",
        frameon=True,
    )
    fig.savefig(fig_dir / "fig01_distribucion_owasp.png", dpi=220, bbox_inches="tight")
    plt.close(fig)

    # --- Gráfico 2: Distribución de ejemplos vulnerables y no vulnerables ---
    fig, ax = plt.subplots(figsize=(6.4, 3.6), constrained_layout=True)
    vuln_counts = df["is_vulnerable"].value_counts().sort_index()
    labels_bin = ["No vulnerable (Seguro)", "Vulnerable"]
    values_bin = [int(vuln_counts.get(0, 0)), int(vuln_counts.get(1, 0))]
    bars = ax.bar(labels_bin, values_bin, color=[SECONDARY, DANGER], width=0.5)
    ax.set_ylabel("Cantidad de registros")
    ax.set_title("Proporción de ejemplos vulnerables frente a no vulnerables")
    for bar, v in zip(bars, values_bin):
        pct = 100.0 * v / n_total
        ax.text(bar.get_x() + bar.get_width() / 2, v + 15, f"{v} ({pct:.1f}%)", ha="center", fontweight="bold")
    ax.set_ylim(0, max(values_bin) * 1.18)
    fig.savefig(fig_dir / "fig02_vulnerable_vs_seguro.png", dpi=220, bbox_inches="tight")
    plt.close(fig)

    # --- Gráfico 3: Distribución de registros por lenguaje de programación ---
    fig, ax = plt.subplots(figsize=(6.8, 3.8), constrained_layout=True)
    lang_split = df.groupby(["language", "is_vulnerable"]).size().unstack(fill_value=0)
    lang_split = lang_split.loc[lang_split.sum(axis=1).sort_values(ascending=False).index]
    x = np.arange(len(lang_split.index))
    w = 0.36
    b1 = ax.bar(x - w / 2, lang_split.get(1, 0), width=w, label="Vulnerable", color=PRIMARY)
    b2 = ax.bar(x + w / 2, lang_split.get(0, 0), width=w, label="No vulnerable", color=SECONDARY)
    ax.set_xticks(x)
    ax.set_xticklabels([s.upper() if s != "config" else "CONFIG" for s in lang_split.index])
    ax.set_ylabel("Número de registros")
    ax.set_title("Distribución de registros por lenguaje de programación y configuración")
    ax.legend(frameon=True)
    for bar in list(b1) + list(b2):
        h = bar.get_height()
        if h > 0:
            ax.text(bar.get_x() + bar.get_width() / 2, h + 4, str(int(h)), ha="center", fontsize=8.5)
    ax.set_ylim(0, max(lang_split.max()) * 1.18)
    fig.savefig(fig_dir / "fig03_distribucion_lenguajes.png", dpi=220, bbox_inches="tight")
    plt.close(fig)

    # --- Gráfico 4: Frecuencia de características o patrones de seguridad relevantes ---
    static_mat = np.array([extract_static_features_single(c) for c in df["code"]])
    binary_feat_names = STATIC_FEATURE_NAMES[2:]  # excluir longitud y líneas
    binary_feat_sums = static_mat[:, 2:].sum(axis=0)
    top_idx = np.argsort(binary_feat_sums)[-12:]
    top_names = [binary_feat_names[i].replace("has_", "").replace("_", " ") for i in top_idx]
    top_vals = [int(binary_feat_sums[i]) for i in top_idx]

    fig, ax = plt.subplots(figsize=(7.0, 4.2), constrained_layout=True)
    bars = ax.barh(top_names, top_vals, color=ACCENT, height=0.66)
    ax.set_xlabel("Frecuencia de aparición en registros")
    ax.set_title("Frecuencia de los 12 patrones estáticos de seguridad más representativos")
    for bar, v in zip(bars, top_vals):
        ax.text(v + 4, bar.get_y() + bar.get_height() / 2, str(v), va="center", fontsize=9)
    ax.set_xlim(0, max(top_vals) * 1.15)
    fig.savefig(fig_dir / "fig04_frecuencia_patrones.png", dpi=220, bbox_inches="tight")
    plt.close(fig)

    # --- Gráfico 5: Visualización del desbalance entre clases (ratio positivo por etiqueta) ---
    fig, ax = plt.subplots(figsize=(7.0, 4.0), constrained_layout=True)
    pos_ratios = [100.0 * owasp_counts[c] / n_total for c in cats]
    neg_ratios = [100.0 - r for r in pos_ratios]
    y_pos = np.arange(len(cats))
    ax.barh(y_pos, pos_ratios, color=DANGER, label="Positivos (etiqueta presente)", height=0.65)
    ax.barh(y_pos, neg_ratios, left=pos_ratios, color="#e2e8f0", label="Negativos (etiqueta ausente)", height=0.65)
    ax.set_yticks(y_pos)
    ax.set_yticklabels(cats)
    ax.invert_yaxis()
    ax.set_xlabel("Porcentaje del conjunto de datos (%)")
    ax.set_title("Desbalance de clases por categoría OWASP en clasificación multietiqueta")
    for idx, r in enumerate(pos_ratios):
        ax.text(r + 1.2, idx, f"{r:.1f}%", va="center", fontsize=8.5, fontweight="bold", color="#1e293b")
    ax.set_xlim(0, 108)
    ax.legend(loc="lower right", frameon=True)
    fig.savefig(fig_dir / "fig05_desbalance_clases.png", dpi=220, bbox_inches="tight")
    plt.close(fig)

    # Guardar resumen JSON de EDA
    summary = {
        "total_records": n_total,
        "vulnerable_records": int(values_bin[1]),
        "non_vulnerable_records": int(values_bin[0]),
        "vulnerable_ratio_pct": round(100.0 * values_bin[1] / n_total, 2),
        "duplicate_codes": n_dups,
        "missing_codes": n_missing,
        "code_len_stats": {
            "mean": round(float(df["code_len"].mean()), 1),
            "median": round(float(df["code_len"].median()), 1),
            "min": int(df["code_len"].min()),
            "max": int(df["code_len"].max()),
        },
        "line_count_stats": {
            "mean": round(float(df["line_count"].mean()), 2),
            "median": round(float(df["line_count"].median()), 1),
            "max": int(df["line_count"].max()),
        },
        "language_counts": df["language"].value_counts().to_dict(),
        "split_counts": df["split"].value_counts().to_dict(),
        "owasp_counts": owasp_counts,
        "most_represented_owasp": max(owasp_counts.items(), key=lambda kv: kv[1]),
        "least_represented_owasp": min(owasp_counts.items(), key=lambda kv: kv[1]),
    }
    with (ROOT / "data" / "processed" / "eda_summary.json").open("w", encoding="utf-8") as f:
        json.dump(summary, f, indent=2, ensure_ascii=False)

    print("EDA completado. 5 gráficos generados en docs/figures/.")
    print(json.dumps(summary, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()
