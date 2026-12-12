"""Motor de descubrimiento de microservicios, extracción de bloques y clasificación ML con el modelo serializado."""

from __future__ import annotations

import re
import hashlib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from vulnminer.catalog import (
    ALL_CATALOG,
    EVALUATED_LABELS,
    LABEL_DESCRIPTIONS,
    MANUAL_VERIFICATION_LABELS,
    NON_EVALUATED_LABELS,
    OWASP_2025_CATALOG,
    OWASP_API_2023_CATALOG,
    infer_cwe_for_labels,
)
from vulnminer.features import STATIC_FEATURE_NAMES, extract_static_features_single
from vulnminer.models import load_model_bundle

SOURCE_EXTENSIONS = {
    ".py": "python",
    ".java": "java",
    ".js": "javascript",
    ".mjs": "javascript",
    ".cjs": "javascript",
    ".ts": "typescript",
    ".tsx": "typescript",
}

CONFIG_FILENAMES = {
    "application.yml",
    "application.yaml",
    "application.properties",
    "dockerfile",
    "docker-compose.yml",
    "docker-compose.yaml",
    "requirements.txt",
    "package.json",
    "pom.xml",
    "openapi.yml",
    "openapi.yaml",
    "swagger.yml",
    "swagger.yaml",
    "openapi.json",
    "swagger.json",
}

IGNORED_DIRS = {
    ".git",
    "node_modules",
    "venv",
    ".venv",
    "__pycache__",
    "dist",
    "build",
    "target",
    ".idea",
    ".vscode",
    "reportes",
}

# Marcadores de inicio de bloques lógicos en código fuente
BLOCK_START_RE = re.compile(
    r"^\s*("
    r"@app\.|@router\.|def\s+|async\s+def\s+|"
    r"@(Get|Post|Put|Patch|Delete|UseGuards|CrossOrigin|PreAuthorize|GetMapping|PostMapping|PutMapping|DeleteMapping|PatchMapping)|"
    r"(public|private|protected)\s+[\w<>\[\]]+\s+\w+\s*\(|"
    r"(export\s+)?(async\s+)?function\s+|"
    r"(?:this\.\w+|(?:const|let|var)\s+\w+)\s*=\s*(?:async\s*)?(?:\([^)]*\)|\w+)\s*=>|"
    r"(app|router)\.(get|post|put|patch|delete|use)\s*\("
    r")"
)


@dataclass
class MicroserviceInfo:
    name: str
    path: str
    technologies: list[str] = field(default_factory=list)
    files_analyzed: int = 0


def detect_technologies(service_dir: Path) -> list[str]:
    techs: list[str] = []
    if (service_dir / "pom.xml").exists() or list(service_dir.rglob("*.java")):
        techs.append("Java / Spring Boot")
    if (service_dir / "requirements.txt").exists() or list(service_dir.rglob("*.py")):
        techs.append("Python / FastAPI")
    if list(service_dir.rglob("*.ts")):
        techs.append("TypeScript / NestJS")
    elif (service_dir / "package.json").exists() or list(service_dir.rglob("*.js")):
        techs.append("JavaScript / Node.js")
    if (service_dir / "Dockerfile").exists():
        techs.append("Docker")
    return techs or ["Configuración / Infraestructura"]


def discover_microservices(root_dir: Path) -> list[MicroserviceInfo]:
    """Identifica automáticamente los microservicios a partir del directorio raíz."""
    services: list[MicroserviceInfo] = []
    for child in sorted(root_dir.iterdir()):
        if not child.is_dir() or child.name in IGNORED_DIRS or child.name.startswith("."):
            continue
        has_marker = any(
            (child / marker).exists()
            for marker in ("package.json", "pom.xml", "requirements.txt", "Dockerfile", "src", "app", "application.yml")
        )
        if has_marker:
            services.append(
                MicroserviceInfo(
                    name=child.name,
                    path=str(child.relative_to(root_dir)),
                    technologies=detect_technologies(child),
                )
            )
    if not services:
        services.append(
            MicroserviceInfo(
                name=root_dir.name,
                path=".",
                technologies=detect_technologies(root_dir),
            )
        )
    return services


def collect_target_files(root_dir: Path, services: list[MicroserviceInfo]) -> list[tuple[str, Path, str]]:
    """Recolecta archivos fuente y de configuración junto con el microservicio al que pertenecen."""
    service_dirs = {svc.name: (root_dir / svc.path).resolve() for svc in services}
    collected: list[tuple[str, Path, str]] = []

    for path in sorted(root_dir.rglob("*")):
        if not path.is_file():
            continue
        if any(part in IGNORED_DIRS or part.startswith(".") for part in path.relative_to(root_dir).parts):
            continue

        fname_lower = path.name.lower()
        ext_lower = path.suffix.lower()
        lang: str | None = None
        if fname_lower in CONFIG_FILENAMES or ext_lower in {".yaml", ".yml", ".properties"}:
            lang = "config"
        elif ext_lower in SOURCE_EXTENSIONS:
            lang = SOURCE_EXTENSIONS[ext_lower]

        if lang is None:
            continue

        resolved = path.resolve()
        assigned_svc = "infraestructura-raiz"
        for svc_name, sdir in service_dirs.items():
            try:
                resolved.relative_to(sdir)
                assigned_svc = svc_name
                break
            except ValueError:
                continue
        collected.append((assigned_svc, path, lang))

    return collected


def extract_code_chunks(text: str, lang: str) -> list[tuple[int, str]]:
    """Divide archivos fuente en bloques lógicos (funciones/rutas) o retorna el archivo completo para configuraciones."""
    if lang == "config":
        lines = text.splitlines()
        first = next((i for i, line in enumerate(lines) if line.strip()), len(lines))
        return [(first + 1, "\n".join(lines[first:]).rstrip())] if first < len(lines) else []

    lines = text.splitlines()

    starts: list[int] = []
    for idx, line in enumerate(lines):
        if BLOCK_START_RE.search(line):
            # Evitar agrupar decoradores consecutivos como bloques separados
            if starts and idx - starts[-1] <= 2 and lines[starts[-1]].lstrip().startswith("@"):
                continue
            starts.append(idx)

    # Conservar también imports, credenciales e inicializaciones globales.
    if not starts or starts[0] != 0:
        starts.insert(0, 0)

    chunks: list[tuple[int, str]] = []
    for i, start_idx in enumerate(starts):
        end_idx = starts[i + 1] if i + 1 < len(starts) else len(lines)
        while start_idx < end_idx and not lines[start_idx].strip():
            start_idx += 1
        block = "\n".join(lines[start_idx:end_idx]).rstrip()
        if block.strip():
            chunks.append((start_idx + 1, block))
    return chunks


def extract_evidence_signals(code: str) -> list[str]:
    """Devuelve descripciones legibles de las señales estáticas activadas como evidencia técnica."""
    feats = extract_static_features_single(code)
    signal_map = {
        "has_dynamic_sql": "Construcción dinámica de consulta SQL con concatenación o interpolación",
        "has_os_exec": "Invocación de comando del sistema operativo o shell",
        "has_rest_endpoint": "Definición de endpoint REST expuesto",
        "has_id_param": "Acceso a recurso mediante identificador en ruta o parámetro",
        "has_mass_assign_pattern": "Asignación directa de propiedades desde el cuerpo de la solicitud",
        "has_http_client_call": "Petición HTTP saliente potencialmente controlada por entrada externa",
        "has_weak_crypto": "Uso de algoritmo criptográfico débil o modo inseguro (MD5/SHA-1/ECB/TLS desactivado)",
        "has_hardcoded_secret": "Presencia de credenciales o clave secreta codificada en texto plano",
        "has_insecure_jwt": "Decodificación o validación insegura de token JWT",
        "has_permissive_cors_or_debug": "Configuración permisiva de CORS (*), modo depuración o endpoints de diagnóstico expuestos",
        "has_privileged_container": "Ejecución de contenedor como root, modo privilegiado o etiqueta mutable :latest",
        "has_unbounded_resource": "Ausencia de límite superior en paginación, tamaño de carga o iteración",
        "has_supply_chain_risk": "Dependencia sin versión fijada, versión obsoleta o carga insegura",
        "has_bad_exception_handling": "Exposición de trazas de error internas o silenciamiento de excepciones",
    }
    signals = []
    for name, val in zip(STATIC_FEATURE_NAMES, feats):
        if name in signal_map and val > 0.5:
            signals.append(signal_map[name])
    return signals


def _severity_rank(sev: str) -> int:
    return {"Crítica": 4, "Alta": 3, "Media": 2, "Baja": 1}.get(sev, 0)


def scan_project(
    root_dir: Path,
    model_path: Path,
    standards: list[str],
    min_confidence: float = 0.45,
) -> dict[str, Any]:
    """Ejecuta el análisis completo del proyecto de microservicios usando el modelo serializado."""
    if not 0.0 <= min_confidence <= 1.0:
        raise ValueError("min_confidence debe estar entre 0 y 1")
    if not standards or set(standards) - {"owasp2025", "api2023"}:
        raise ValueError("Estándares desconocidos o vacíos")
    bundle = load_model_bundle(model_path)
    pipeline = bundle["pipeline"]
    model = bundle["model"]
    label_names: list[str] = bundle["evaluated_labels"]

    services = discover_microservices(root_dir)
    svc_map = {s.name: s for s in services}
    files = collect_target_files(root_dir, services)

    for svc_name, _, _ in files:
        if svc_name in svc_map:
            svc_map[svc_name].files_analyzed += 1

    # Preparar todos los bloques de código para inferencia por lotes
    chunk_records: list[dict[str, Any]] = []
    for svc_name, fpath, lang in files:
        try:
            content = fpath.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        rel_path = str(fpath.relative_to(root_dir))
        if svc_name in svc_map and svc_map[svc_name].path != ".":
            try:
                rel_in_svc = str(fpath.relative_to(root_dir / svc_map[svc_name].path))
            except ValueError:
                rel_in_svc = rel_path
        else:
            rel_in_svc = rel_path

        for start_line, block in extract_code_chunks(content, lang):
            chunk_records.append({
                "service": svc_name,
                "file": rel_in_svc,
                "full_rel_path": rel_path,
                "line": start_line,
                "language": lang,
                "code": block,
            })

    findings: list[dict[str, Any]] = []
    if chunk_records:
        codes = [c["code"] for c in chunk_records]
        langs = [c["language"] for c in chunk_records]
        X = pipeline.transform(codes, langs)
        y_bin_pred, Y_pred, p_bin, p_multi = model.predict(X)

        finding_idx = 1
        for i, rec in enumerate(chunk_records):
            bin_conf = float(p_bin[i])
            if y_bin_pred[i] == 0 or bin_conf < min_confidence:
                continue

            # Etiquetas OWASP predichas por el modelo ML
            pred_labels = []
            label_probs: dict[str, float] = {}
            for j, lbl in enumerate(label_names):
                prob = float(p_multi[i, j])
                label_probs[lbl] = round(prob, 4)
                if Y_pred[i, j] == 1 and prob >= min_confidence:
                    pred_labels.append(lbl)

            # Filtrar según estándares solicitados
            owasp_2025 = [l for l in pred_labels if l in OWASP_2025_CATALOG] if "owasp2025" in standards else []
            owasp_api = [l for l in pred_labels if l in OWASP_API_2023_CATALOG] if "api2023" in standards else []
            filtered_labels = owasp_2025 + owasp_api

            # Si el clasificador binario detectó riesgo pero ninguna categoría supera el umbral -> Pendiente de revisión
            if not filtered_labels:
                # Una categoría excluida por --standards no es un caso sin clasificar.
                if pred_labels:
                    continue
                status = "Pendiente de revisión"
                severity = "Media"
                sev_just = "El modelo detectó anomalía de seguridad, pero la evidencia por categoría OWASP resultó insuficiente para asignación automática."
                description = "Posible patrón de riesgo detectado con evidencia insuficiente para clasificación OWASP definitiva"
                remediation = "Realizar revisión manual de código y pruebas dinámicas para confirmar el impacto y la categoría aplicable."
                cwe_id = "No determinado"
                model_conf = round(bin_conf, 2)
            else:
                top_lbl = max(filtered_labels, key=lambda l: label_probs[l])
                model_conf = round(max(bin_conf, label_probs[top_lbl]), 2)
                # Severidad independiente de la confianza del modelo (basada en impacto OWASP)
                best_sev_lbl = max(filtered_labels, key=lambda l: _severity_rank(ALL_CATALOG[l]["default_severity"]))
                severity = ALL_CATALOG[best_sev_lbl]["default_severity"]
                sev_just = ALL_CATALOG[best_sev_lbl]["severity_justification"]
                description = LABEL_DESCRIPTIONS.get(top_lbl, ALL_CATALOG[top_lbl]["name_es"])
                remediation = ALL_CATALOG[best_sev_lbl]["remediation"]
                cwe_id = infer_cwe_for_labels(filtered_labels, rec["code"].lower())
                if any(l in MANUAL_VERIFICATION_LABELS for l in filtered_labels) or model_conf < 0.75:
                    status = "Requiere verificación manual"
                else:
                    status = "Hallazgo potencial (requiere confirmación)"

            signals = extract_evidence_signals(rec["code"])
            snippet_lines = rec["code"].splitlines()
            snippet_preview = "\n".join(snippet_lines)

            findings.append({
                "id": f"HALLAZGO-{finding_idx:03d}",
                "service": rec["service"],
                "file": rec["file"],
                "full_rel_path": rec["full_rel_path"],
                "line": rec["line"],
                "end_line": rec["line"] + len(snippet_lines) - 1,
                "language": rec["language"],
                "description": description,
                "technical_evidence": {
                    "snippet": snippet_preview,
                    "signals": signals or ["Patrón léxico-estructural detectado por el clasificador supervisado"],
                },
                "owasp_top10_2025": owasp_2025 or ["Pendiente de revisión"],
                "owasp_api_2023": owasp_api or ["No aplica"],
                "cwe_id": cwe_id,
                "model_confidence": model_conf,
                "estimated_severity": severity,
                "severity_justification": sev_just,
                "remediation": remediation,
                "verification_status": status,
                "label_probabilities": {l: label_probs[l] for l in filtered_labels},
            })
            finding_idx += 1

    # Resúmenes por microservicio y por categoría
    by_service: dict[str, int] = {s.name: 0 for s in services}
    by_category: dict[str, int] = {}
    for f in findings:
        by_service[f["service"]] = by_service.get(f["service"], 0) + 1
        for cat in f["owasp_top10_2025"] + f["owasp_api_2023"]:
            if cat not in ("No aplica", "Pendiente de revisión"):
                by_category[cat] = by_category.get(cat, 0) + 1

    return {
        "project_name": root_dir.resolve().name,
        "root_path": str(root_dir.resolve()),
        "model_info": {
            "model_name": bundle["model_name"],
            "version": bundle["version"],
            "model_sha256": hashlib.sha256(model_path.read_bytes()).hexdigest(),
            "dataset_sha256": bundle.get("dataset_sha256"),
            "evaluated_categories": label_names,
            "non_evaluated_categories": [
                {
                    "code": code,
                    "name_es": ALL_CATALOG[code]["name_es"],
                    "standard": ALL_CATALOG[code]["standard"],
                    "reason": ALL_CATALOG[code].get("non_evaluated_reason", "Datos insuficientes"),
                }
                for code in NON_EVALUATED_LABELS
            ],
        },
        "standards_requested": standards,
        "summary": {
            "microservices_identified": len(services),
            "files_analyzed": len(files),
            "code_blocks_evaluated": len(chunk_records),
            "potential_findings": len(findings),
            "by_service": by_service,
            "by_category": by_category,
        },
        "microservices": [
            {
                "name": s.name,
                "path": s.path,
                "technologies": s.technologies,
                "files_analyzed": s.files_analyzed,
            }
            for s in services
        ],
        "findings": findings,
    }
