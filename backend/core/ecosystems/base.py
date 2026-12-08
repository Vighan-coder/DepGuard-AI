from __future__ import annotations

from abc import ABC, abstractmethod
from pathlib import Path
from typing import Any


class EcosystemAdapter(ABC):
    name: str = ""
    osv_ecosystem: str = ""
    supported_files: tuple[str, ...] = ()
    top_packages_file: Path | None = None

    @abstractmethod
    def detect(self, filename: str, content: str = "") -> bool:
        """Return True if this adapter handles filename/content."""

    @abstractmethod
    def parse(self, content: str, filename: str = "") -> dict[str, Any]:
        """
        Return {
            "file_type": str,
            "resolution_mode": str,
            "resolution_notice": str | None,
            "dependencies": list[{
                "name": str,
                "version_specifier": str | None,
                "version": str | None,
                "is_direct": bool,
                "introduced_by": list[str],
                "depends_on": list[str],
                "source_file": str,
                "ecosystem": str,
            }],
        }
        """

    @abstractmethod
    def normalize_name(self, name: str) -> str:
        """Canonicalize package name for this ecosystem."""

    @abstractmethod
    def compare_versions(self, a: str, b: str) -> int:
        """Return -1 if a < b, 0 if a == b, 1 if a > b."""

    def extract_fixed_versions(self, vuln_data: dict[str, Any], package_name: str) -> list[str]:
        norm_target = self.normalize_name(package_name)
        fixed: list[str] = []
        for affected in vuln_data.get("affected", []):
            pkg = affected.get("package", {})
            if self.normalize_name(pkg.get("name", "")) != norm_target:
                continue
            eco = pkg.get("ecosystem")
            if eco and eco.lower() != self.osv_ecosystem.lower():
                continue
            for r in affected.get("ranges", []):
                for event in r.get("events", []):
                    if event.get("fixed"):
                        fixed.append(str(event["fixed"]))
        return fixed

    @abstractmethod
    def fix_command(
        self,
        pkg: str,
        version: str,
        is_direct: bool = True,
        introduced_by: list[str] | None = None,
    ) -> str:
        """Return a single-package upgrade command."""

    @abstractmethod
    def patch_file(
        self,
        content: str,
        upgrades: dict[str, str],
        malicious_packages: set[str] | list[str] | None = None,
    ) -> str:
        """Patch dependency file in place while preserving comments and formatting."""