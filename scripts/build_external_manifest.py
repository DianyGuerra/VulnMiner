"""Etiquetas de referencia fijadas por inspección del código, antes de inferencia.

No importa ni ejecuta las aplicaciones externas. Las etiquetas negativas indican
ausencia observable de las categorías evaluadas en el alcance del fragmento.
"""
import ast
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
BASE = ROOT / "evaluation" / "external"

# Proyecto, archivo, símbolo, etiquetas, CWE y criterio independiente de las predicciones.
CASES = [
    ("VAmPI", "api_views/users.py", "register_user", ["A01:2025", "API3:2023"], "CWE-915",
     "Con vuln=True, el registro permite definir admin desde el cuerpo de la solicitud."),
    ("VAmPI", "api_views/users.py", "login_user", ["A07:2025", "API2:2023"], "CWE-204",
     "Con vuln=True, distingue usuario inexistente de contraseña incorrecta y permite enumeración."),
    ("VAmPI", "api_views/users.py", "update_password", ["A01:2025", "API1:2023"], "CWE-639",
     "Con vuln=True, modifica la contraseña del username de la ruta sin compararlo con el sujeto del token."),
    ("VAmPI", "api_views/users.py", "debug", ["A01:2025", "API3:2023"], "CWE-200",
     "La función de depuración devuelve todos los detalles de todos los usuarios sin control local de acceso."),
    ("VAmPI", "api_views/books.py", "get_by_title", ["A01:2025", "API1:2023"], "CWE-639",
     "Con vuln=True, consulta el libro solo por título y devuelve el secreto sin filtrar por propietario."),
    ("VAmPI", "api_views/users.py", "me", [], "NONE",
     "Valida el token y consulta la identidad de resp['sub']; no devuelve contraseñas. Se presupone token_validator correcto."),
    ("VAmPI", "api_views/users.py", "delete_user", [], "NONE",
     "Valida token y requiere user.admin antes de eliminar otra cuenta. Se presupone token_validator correcto."),
    ("VAmPI", "api_views/books.py", "add_new_book", [], "NONE",
     "Valida el esquema, autentica y asigna el propietario desde el token, no desde la solicitud."),
    ("VAmPI", "api_views/main.py", "basic", [], "NONE",
     "Devuelve información pública del laboratorio; no accede a datos de usuarios ni ejecuta entradas."),
    ("NodeGoat", "app/routes/allocations.js", "displayAllocations", ["A01:2025", "API1:2023"], "CWE-639",
     "Obtiene userId de req.params y consulta asignaciones de ese usuario. El propio upstream documenta el arreglo por sesión."),
    ("NodeGoat", "app/routes/contributions.js", "handleContributionsUpdate", ["A05:2025"], "CWE-95",
     "Ejecuta eval sobre tres campos de req.body antes de validarlos: inyección de JavaScript del servidor."),
    ("NodeGoat", "app/routes/contributions.js", "displayContributions", [], "NONE",
     "Consulta contribuciones usando userId de la sesión, dentro de una ruta protegida por isLoggedIn en index.js."),
]


def main():
    cases = []
    for project, file, symbol, labels, cwe, reason in CASES:
        path = BASE / project / file
        source = path.read_text(encoding="utf-8")
        if path.suffix == ".py":
            node = next(n for n in ast.parse(source).body if isinstance(n, ast.FunctionDef) and n.name == symbol)
            start, end = node.lineno, node.end_lineno
        else:
            lines = source.splitlines()
            start = next(i + 1 for i, line in enumerate(lines) if f"this.{symbol} =" in line)
            end = next(i + 1 for i in range(start, len(lines)) if lines[i] == "    };")
        cases.append({"id": f"EXT-{len(cases)+1:03}", "project": project, "file": file,
                      "symbol": symbol, "start_line": start, "end_line": end,
                      "language": "python" if path.suffix == ".py" else "javascript",
                      "labels": labels, "cwe_id": cwe, "rationale": reason})
    manifest = {"protocol": "Selección y etiquetas de referencia anteriores a inferencia; proyectos totalmente excluidos de train/val/test y de selección de modelo/umbrales.",
                "scope": "12 fragmentos de dos aplicaciones educativas externas, no snapshots completos ni prueba de despliegue de microservicios. Negativos limitados a contexto y categorías observables. Revisión humana adicional recomendada.",
                "runtime_condition": "VAmPI vuln=True; NodeGoat versión vulnerable upstream. Solo análisis estático: las aplicaciones no se ejecutan.",
                "cases": cases}
    (BASE / "cases.json").write_text(json.dumps(manifest, indent=2, ensure_ascii=False), encoding="utf-8")
    print(f"Referencias externas: {len(cases)} fragmentos, {len({c['project'] for c in cases})} proyectos")


if __name__ == "__main__":
    main()
