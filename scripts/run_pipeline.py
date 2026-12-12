"""Reproduce notebooks, modelo, evaluación, reportes e informe; se detiene ante errores."""
import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def main():
    env = dict(os.environ, PYTHONPATH=str(ROOT / "src"), PYTHONIOENCODING="utf-8")
    commands = [
        ["scripts/build_notebooks.py", "--execute"],
        ["-m", "vulnminer.cli", "scan", "demo-microservicios", "--output", "reportes"],
        ["-m", "unittest", "discover", "-s", "tests", "-v"],
        ["scripts/build_technical_report.py"],
    ]
    for command in commands:
        print("Ejecutando:", sys.executable, *command, flush=True)
        completed = subprocess.run([sys.executable, *command], cwd=ROOT, env=env,
                                   text=True, encoding="utf-8", errors="replace", stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        print(completed.stdout, flush=True)
        if command[:2] == ["-m", "vulnminer.cli"]:
            (ROOT / "reportes/consola_salida.txt").write_text(completed.stdout, encoding="utf-8")
        if command[:2] == ["-m", "unittest"]:
            (ROOT / "reportes/pruebas_qa.txt").write_text(completed.stdout, encoding="utf-8")
        if completed.returncode:
            raise SystemExit(completed.returncode)
    print("Pipeline completo. Resultados en models/, notebooks/, reportes/ y docs/.")


if __name__ == "__main__":
    main()
