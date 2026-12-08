from __future__ import annotations

from backend.core.ecosystems.base import EcosystemAdapter
from backend.core.ecosystems.python import PythonAdapter

_ADAPTERS: list[EcosystemAdapter] = [
    PythonAdapter(),
]

_BY_OSV: dict[str, EcosystemAdapter] = {a.osv_ecosystem.lower(): a for a in _ADAPTERS}
_BY_NAME: dict[str, EcosystemAdapter] = {a.name.lower(): a for a in _ADAPTERS}


def detect_adapter(filename: str, content: str = "") -> EcosystemAdapter | None:
    for adapter in _ADAPTERS:
        if adapter.detect(filename, content):
            return adapter
    return None


def get_adapter(ecosystem: str | None) -> EcosystemAdapter:
    key = (ecosystem or "PyPI").strip().lower()
    return _BY_OSV.get(key) or _BY_NAME.get(key) or _ADAPTERS[0]


def list_supported_formats() -> list[str]:
    formats: list[str] = []
    for adapter in _ADAPTERS:
        formats.extend(adapter.supported_files)
    return formats