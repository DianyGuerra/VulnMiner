"""Descarga únicamente fuentes de evaluación y licencias; nunca ejecuta los proyectos.

La primera adquisición requiere --initialize. Las siguientes usan commits y hashes
de sources.json y fallan si un archivo remoto no coincide.
"""
import argparse
import hashlib
import json
from pathlib import Path
from urllib.request import Request, urlopen

ROOT = Path(__file__).resolve().parents[1]
DEST = ROOT / "evaluation" / "external"
PROJECTS = {
    "VAmPI": ("erev0s/VAmPI", ["api_views/users.py", "api_views/books.py", "api_views/main.py", "LICENSE"]),
    "NodeGoat": ("OWASP/NodeGoat", ["app/routes/allocations.js", "app/routes/contributions.js", "app/routes/index.js", "LICENSE"]),
}


def fetch(url):
    with urlopen(Request(url, headers={"User-Agent": "VulnMiner-academic-QA"}), timeout=45) as response:
        return response.read()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--initialize", action="store_true")
    args = parser.parse_args()
    manifest_path = DEST / "sources.json"
    if manifest_path.exists():
        sources = json.loads(manifest_path.read_text(encoding="utf-8"))
    elif args.initialize:
        sources = {}
        for name, (repo, files) in PROJECTS.items():
            commit = json.loads(fetch(f"https://api.github.com/repos/{repo}/commits/master"))["sha"]
            sources[name] = {"repository": f"https://github.com/{repo}", "commit": commit,
                             "files": [{"path": path} for path in files]}
    else:
        parser.error("Falta sources.json; use --initialize solamente en la adquisición inicial")
    for name, source in sources.items():
        repo = source["repository"].removeprefix("https://github.com/")
        for entry in source["files"]:
            path = entry["path"]
            data = fetch(f"https://raw.githubusercontent.com/{repo}/{source['commit']}/{path}")
            digest = hashlib.sha256(data).hexdigest()
            if entry.get("sha256", digest) != digest:
                raise ValueError(f"Hash inesperado: {name}/{path}")
            target = DEST / name / path
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(data)
            entry.update(sha256=digest, url=f"https://github.com/{repo}/blob/{source['commit']}/{path}")
        print(name, source["commit"])
    DEST.mkdir(parents=True, exist_ok=True)
    manifest_path.write_text(json.dumps(sources, indent=2), encoding="utf-8")


if __name__ == "__main__":
    main()
