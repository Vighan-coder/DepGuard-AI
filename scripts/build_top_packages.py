import json
import re
from pathlib import Path
import httpx

SOURCE_URL = "https://hugovk.github.io/top-pypi-packages/top-pypi-packages-30-days.min.json"
OUT_PATH = Path(__file__).resolve().parents[1] / "backend" / "data" / "top_pypi_packages.json"


def normalize_name(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower().strip("-")


def main(limit: int = 5000) -> None:
    resp = httpx.get(SOURCE_URL, timeout=30.0, follow_redirects=True)
    resp.raise_for_status()
    rows = resp.json().get("rows", [])
    seen: set[str] = set()
    names: list[str] = []
    for row in rows:
        proj = row.get("project")
        if not proj:
            continue
        norm = normalize_name(str(proj))
        if norm and norm not in seen:
            seen.add(norm)
            names.append(norm)
            if len(names) >= limit:
                break

    OUT_PATH.parent.mkdir(parents=True, exist_ok=True)
    OUT_PATH.write_text(json.dumps(names, indent=2), encoding="utf-8")
    print(f"Wrote {len(names)} packages to {OUT_PATH}")


if __name__ == "__main__":
    main()