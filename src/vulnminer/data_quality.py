"""Identidad de fragmentos y validación de particiones, sin ajustar el modelo."""

from __future__ import annotations

import hashlib
import re
from collections import Counter
from vulnminer.catalog import ALL_CATALOG, EVALUATED_LABELS


def canonical_code(code: str) -> str:
    """Ignora comentarios de línea completa y diferencias de espacios."""
    lines = [line for line in code.splitlines() if not line.lstrip().startswith(("#", "//"))]
    return re.sub(r"\s+", " ", "\n".join(lines)).strip()


def code_hash(code: str) -> str:
    return hashlib.sha256(canonical_code(code).encode("utf-8")).hexdigest()


def validate_partitions(records: list[dict]) -> dict:
    if len(records) < 500 or sum(int(r["is_vulnerable"]) == 0 for r in records) < 100:
        raise ValueError("Se requieren al menos 500 registros y 100 no vulnerables")
    if len({r["id"] for r in records}) != len(records):
        raise ValueError("Identificadores duplicados")
    hashes: dict[str, str] = {}
    families: dict[str, str] = {}
    for r in records:
        if not canonical_code(r["code"]) or r["split"] not in {"train", "val", "test"}:
            raise ValueError("Fragmento vacío o partición inválida")
        digest = code_hash(r["code"])
        if digest in hashes:
            raise ValueError(f"Código duplicado tras normalización: {r['id']}")
        hashes[digest] = r["split"]
        family = r["template_family"]
        if family in families and families[family] != r["split"]:
            raise ValueError(f"Familia compartida entre particiones: {family}")
        families[family] = r["split"]
        labels = set(filter(None, r["labels"].split(";")))
        if bool(int(r["is_vulnerable"])) != bool(labels):
            raise ValueError(f"Etiqueta binaria inconsistente: {r['id']}")
    coverage = {}
    all_labels = set(label for r in records for label in r["labels"].split(";") if label)
    if all_labels - set(ALL_CATALOG):
        raise ValueError("Categorías de referencia desconocidas")
    required_labels = all_labels & set(EVALUATED_LABELS)
    for split in ("train", "val", "test"):
        subset = [r for r in records if r["split"] == split]
        labels = Counter(label for r in subset for label in r["labels"].split(";") if label)
        if not required_labels <= set(labels) or not any(int(r["is_vulnerable"]) == 0 for r in subset):
            raise ValueError(f"Faltan clases en {split}")
        coverage[split] = {"records": len(subset), "families": len({r['template_family'] for r in subset}),
                           "safe": sum(int(r['is_vulnerable']) == 0 for r in subset), "labels": dict(labels)}
    return {"canonical_duplicates": 0, "family_overlap": 0, "splits": coverage,
            "non_evaluated_reference_labels": dict(Counter(label for r in records for label in r["labels"].split(";")
                                                          if label and label not in EVALUATED_LABELS))}
