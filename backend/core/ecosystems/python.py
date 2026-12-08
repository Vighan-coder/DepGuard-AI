from __future__ import annotations

import re
from pathlib import Path
from typing import Any
from packaging.version import InvalidVersion, Version

from backend.core.ecosystems.base import EcosystemAdapter
from backend.core.github_service import patch_requirements_content
from backend.core.lockfile_parser import parse_and_resolve_dependencies


class PythonAdapter(EcosystemAdapter):
    name = "python"
    osv_ecosystem = "PyPI"
    supported_files = ("requirements*.txt", "poetry.lock", "uv.lock", "Pipfile.lock")
    top_packages_file = Path(__file__).resolve().parents[2] / "data" / "top_pypi_packages.json"

    def detect(self, filename: str, content: str = "") -> bool:
        fname = (filename or "").lower()
        return fname.endswith(".txt") or fname.endswith(("poetry.lock", "uv.lock", "pipfile.lock"))

    def normalize_name(self, name: str) -> str:
        return re.sub(r"[-_.]+", "-", (name or "")).lower().strip("-")

    def compare_versions(self, a: str, b: str) -> int:
        try:
            va = Version(str(a).strip().lstrip("v="))
            vb = Version(str(b).strip().lstrip("v="))
            return -1 if va < vb else (1 if va > vb else 0)
        except InvalidVersion:
            sa, sb = str(a).strip(), str(b).strip()
            return -1 if sa < sb else (1 if sa > sb else 0)

    def parse(self, content: str, filename: str = "requirements.txt") -> dict[str, Any]:
        parsed = parse_and_resolve_dependencies(filename, content)
        for dep in parsed.get("dependencies", []):
            spec = (dep.get("version_specifier") or "").strip()
            dep["version"] = spec[2:].strip() if spec.startswith("==") else None
            dep["source_file"] = dep.get("source_file") or filename
            dep["ecosystem"] = self.osv_ecosystem
        return parsed

    def fix_command(
        self,
        pkg: str,
        version: str,
        is_direct: bool = True,
        introduced_by: list[str] | None = None,
    ) -> str:
        parent = introduced_by[0] if introduced_by else None
        if is_direct or not parent:
            return f"pip install {pkg}=={version}"
        return f"pip install --upgrade {parent} {pkg}>={version}"

    def patch_file(
        self,
        content: str,
        upgrades: dict[str, str],
        malicious_packages: set[str] | list[str] | None = None,
    ) -> str:
        return patch_requirements_content(content, upgrades, malicious_packages=malicious_packages)