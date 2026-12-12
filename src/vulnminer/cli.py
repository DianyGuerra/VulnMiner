"""Interfaz de línea de comandos (CLI) para VulnMiner."""

from __future__ import annotations

from pathlib import Path
import math

import click

from vulnminer.reporter import format_console_report, write_html_report, write_json_report
from vulnminer.scanner import scan_project


def _finite_confidence(ctx, param, value):
    if not math.isfinite(value):
        raise click.BadParameter("La confianza debe ser un número finito entre 0 y 1.")
    return value


def _default_model_path() -> Path:
    # Localiza models/vulnminer_model.pkl.gz relativo al paquete instalado o al repositorio
    here = Path(__file__).resolve()
    candidates = [
        here.parents[2] / "models" / "vulnminer_model.pkl.gz",
        Path.cwd() / "models" / "vulnminer_model.pkl.gz",
    ]
    for c in candidates:
        if c.exists():
            return c
    return candidates[0]


@click.group()
@click.version_option("1.1.0", prog_name="vulnminer")
def main() -> None:
    """VulnMiner: Análisis inteligente de seguridad en microservicios mediante minería de datos (SEMMA)."""


@main.command()
@click.argument("target", type=click.Path(exists=True, file_okay=False, path_type=Path), default=".")
@click.option(
    "--standards",
    default="owasp2025,api2023",
    show_default=True,
    help="Estándares OWASP a aplicar separados por coma (owasp2025, api2023).",
)
@click.option(
    "--format",
    "formats",
    default="json,html",
    show_default=True,
    help="Formatos de reporte a exportar separados por coma (json, html).",
)
@click.option(
    "--output",
    "output_dir",
    type=click.Path(file_okay=False, path_type=Path),
    default=Path("./reportes"),
    show_default=True,
    help="Directorio de salida para los reportes generados.",
)
@click.option(
    "--model",
    "model_path",
    type=click.Path(exists=True, dir_okay=False, path_type=Path),
    default=None,
    help="Ruta al archivo de modelo serializado (.pkl.gz).",
)
@click.option(
    "--min-confidence",
    default=0.45,
    show_default=True,
    type=click.FloatRange(0.0, 1.0),
    callback=_finite_confidence,
    help="Umbral mínimo de confianza del clasificador ML para reportar hallazgos.",
)
def scan(
    target: Path,
    standards: str,
    formats: str,
    output_dir: Path,
    model_path: Path | None,
    min_confidence: float,
) -> None:
    """Analiza un proyecto de microservicios desde su directorio raíz utilizando el modelo ML entrenado."""
    resolved_model = model_path or _default_model_path()
    if not resolved_model.exists():
        raise click.ClickException(f"No se encontró el modelo serializado en: {resolved_model}")

    std_list = [s.strip().lower() for s in standards.split(",") if s.strip()]
    fmt_list = [f.strip().lower() for f in formats.split(",") if f.strip()]
    if not std_list or set(std_list) - {"owasp2025", "api2023"}:
        raise click.BadParameter("Use owasp2025, api2023 o ambos.", param_hint="--standards")
    if not fmt_list or set(fmt_list) - {"json", "html"}:
        raise click.BadParameter("Use json, html o ambos.", param_hint="--format")

    result = scan_project(
        root_dir=target,
        model_path=resolved_model,
        standards=std_list,
        min_confidence=min_confidence,
    )

    generated: list[str] = []
    if "json" in fmt_list:
        p = write_json_report(result, output_dir / "analisis.json")
        generated.append(str(p))
    if "html" in fmt_list:
        p = write_html_report(result, output_dir / "analisis.html")
        generated.append(str(p))

    click.echo(format_console_report(result, generated))


if __name__ == "__main__":
    main()
