import json
import os
import re
import subprocess
import sys
import tempfile
import tomllib
from pathlib import Path

from backend.core.dependency_parser import parse_requirements

# Block flags/URLs/local paths that could trigger arbitrary build or index execution
_UNSAFE_LINE_RE = re.compile(
    r"(^|\s)(--index-url|-i|--extra-index-url|--find-links|-f|-e|--editable|"
    r"--config-settings|--install-option|--global-option|git\+|hg\+|svn\+|bzr\+|"
    r"https?://|file://)",
    re.IGNORECASE,
)


def detect_file_type(filename: str, content: str) -> str:
    lower = filename.lower()
    if lower.endswith("poetry.lock"):
        return "poetry.lock"
    if lower.endswith("uv.lock"):
        return "uv.lock"
    if lower.endswith("pipfile.lock"):
        return "pipfile.lock"
    if lower.endswith(".txt"):
        if "# via " in content or "--hash=" in content:
            return "pip-compile"
        return "requirements.txt"
    raise ValueError("Unsupported file type. Upload requirements.txt, poetry.lock, uv.lock, or Pipfile.lock.")


def _parse_poetry_lock(content: str) -> list[dict]:
    data = tomllib.loads(content)
    packages = data.get("package", [])
    dep_map: dict[str, list[str]] = {}
    all_pkgs = []

    for pkg in packages:
        name = pkg.get("name", "").strip()
        version = pkg.get("version", "").strip()
        if not name or not version:
            continue
        deps = list((pkg.get("dependencies") or {}).keys())
        dep_map[name.lower()] = [d.lower() for d in deps]
        all_pkgs.append({"name": name, "version": version, "deps": deps})

    referenced = {child for children in dep_map.values() for child in children}
    parents_of: dict[str, str] = {}
    for p, children in dep_map.items():
        for c in children:
            parents_of.setdefault(c, p)

    results = []
    for pkg in all_pkgs:
        lname = pkg["name"].lower()
        is_direct = lname not in referenced
        path = _trace_path(lname, parents_of) if not is_direct else []
        results.append({
            "name": pkg["name"],
            "version_specifier": f"=={pkg['version']}",
            "is_direct": is_direct,
            "introduced_by": path,
            "depends_on": pkg["deps"],
        })
    return results


def _parse_uv_lock(content: str) -> list[dict]:
    data = tomllib.loads(content)
    packages = data.get("package", [])
    dep_map: dict[str, list[str]] = {}
    all_pkgs = []

    for pkg in packages:
        name = pkg.get("name", "").strip()
        version = pkg.get("version", "").strip()
        if not name or not version:
            continue
        # Skip virtual root project entry if it has no source or matches editable root
        source = pkg.get("source") or {}
        if source.get("virtual") == ".":
            continue
        deps = [d.get("name", "") for d in pkg.get("dependencies", []) if d.get("name")]
        dep_map[name.lower()] = [d.lower() for d in deps]
        all_pkgs.append({"name": name, "version": version, "deps": deps})

    referenced = {child for children in dep_map.values() for child in children}
    parents_of: dict[str, str] = {}
    for p, children in dep_map.items():
        for c in children:
            parents_of.setdefault(c, p)

    results = []
    for pkg in all_pkgs:
        lname = pkg["name"].lower()
        is_direct = lname not in referenced
        path = _trace_path(lname, parents_of) if not is_direct else []
        results.append({
            "name": pkg["name"],
            "version_specifier": f"=={pkg['version']}",
            "is_direct": is_direct,
            "introduced_by": path,
            "depends_on": pkg["deps"],
        })
    return results


def _parse_pipfile_lock(content: str) -> list[dict]:
    data = json.loads(content)
    results = []
    for section in ("default", "develop"):
        for name, meta in (data.get(section) or {}).items():
            ver = (meta.get("version") or "").strip()
            results.append({
                "name": name,
                "version_specifier": ver if ver.startswith("==") else (f"=={ver}" if ver else ""),
                "is_direct": True,
                "introduced_by": [],
                "depends_on": [],
            })
    return results


def _parse_pip_compile(content: str) -> list[dict]:
    parsed = parse_requirements(content)
    lines = content.splitlines()
    via_map: dict[str, list[str]] = {}

    current_pkg: str | None = None
    for raw in lines:
        stripped = raw.strip()
        if not stripped:
            continue
        if not stripped.startswith("#"):
            pkg_part = stripped.split(";")[0].split("\\")[0].strip()
            pkg_name = re.split(r"[=<>!~\[\s]", pkg_part, maxsplit=1)[0].strip().lower()
            current_pkg = pkg_name or None
        elif current_pkg and "# via " in stripped.lower():
            after = stripped.split("via", 1)[1].strip()
            if after and not after.startswith("-r "):
                via_map.setdefault(current_pkg, []).append(after)
        elif current_pkg and stripped.startswith("#   ") and not stripped.startswith("#   -r "):
            parent = stripped.lstrip("# ").strip()
            if parent:
                via_map.setdefault(current_pkg, []).append(parent)

    results = []
    for dep in parsed.get("dependencies", []):
        lname = dep["name"].lower()
        parents = via_map.get(lname, [])
        is_direct = len(parents) == 0
        intro_path = [parents[0], dep["name"]] if parents else []
        results.append({
            **dep,
            "is_direct": is_direct,
            "introduced_by": intro_path,
            "depends_on": [],
        })
    return results


def _trace_path(target: str, parents_of: dict[str, str], max_depth: int = 8) -> list[str]:
    path = [target]
    seen = {target}
    cur = target
    for _ in range(max_depth):
        parent = parents_of.get(cur)
        if not parent or parent in seen:
            break
        path.append(parent)
        seen.add(parent)
        cur = parent
    path.reverse()
    return path


def _sanitize_requirements_lines(content: str) -> tuple[list[str], list[str]]:
    safe_lines = []
    blocked = []
    for raw in content.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if _UNSAFE_LINE_RE.search(line):
            blocked.append(line)
            continue
        safe_lines.append(line)
    return safe_lines, blocked


def _resolve_with_pip_dry_run(safe_lines: list[str], timeout_sec: int = 25) -> list[dict] | None:
    if not safe_lines:
        return []

    with tempfile.TemporaryDirectory(prefix="depguard_res_") as tmpdir:
        req_file = Path(tmpdir) / "req.txt"
        req_file.write_text("\n".join(safe_lines), encoding="utf-8")

        safe_env = {
            "PATH": os.environ.get("PATH", ""),
            "SYSTEMROOT": os.environ.get("SYSTEMROOT", ""),
            "TEMP": tmpdir,
            "TMP": tmpdir,
            "PIP_NO_INPUT": "1",
            "PIP_DISABLE_PIP_VERSION_CHECK": "1",
        }

        cmd = [
            sys.executable,
            "-m",
            "pip",
            "install",
            "--dry-run",
            "--ignore-installed",
            "--only-binary",
            ":all:",
            "--report",
            "-",
            "-r",
            str(req_file),
        ]
        try:
            proc = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=timeout_sec,
                stdin=subprocess.DEVNULL,
                env=safe_env,
                cwd=tmpdir,
            )
            if proc.returncode != 0 or not proc.stdout.strip():
                return None
            report = json.loads(proc.stdout)
        except Exception:
            return None

    installs = report.get("install", [])
    if not installs:
        return None

    parents_of: dict[str, str] = {}
    pkg_deps: dict[str, list[str]] = {}
    for item in installs:
        meta = item.get("metadata", {})
        pname = (meta.get("name") or "").lower()
        req_dists = meta.get("requires_dist") or []
        children = []
        for rd in req_dists:
            # Skip environment-marker-only extras if obviously optional
            if "; extra ==" in rd:
                continue
            cname = re.split(r"[=<>!~\[\s;]", rd, maxsplit=1)[0].strip().lower()
            if cname:
                children.append(cname)
                parents_of.setdefault(cname, pname)
        pkg_deps[pname] = children

    resolved = []
    for item in installs:
        meta = item.get("metadata", {})
        name = meta.get("name", "")
        version = meta.get("version", "")
        if not name or not version:
            continue
        is_direct = bool(item.get("requested", False))
        lname = name.lower()
        intro = [] if is_direct else _trace_path(lname, parents_of)
        resolved.append({
            "name": name,
            "version_specifier": f"=={version}",
            "is_direct": is_direct,
            "introduced_by": intro,
            "depends_on": pkg_deps.get(lname, []),
        })
    return resolved


def parse_and_resolve_dependencies(filename: str, content: str) -> dict:
    file_type = detect_file_type(filename, content)

    if file_type == "poetry.lock":
        deps = _parse_poetry_lock(content)
        return {
            "file_type": file_type,
            "resolution_status": "lockfile",
            "resolution_notice": None,
            "total_dependencies": len(deps),
            "dependencies": deps,
            "errors": [],
        }

    if file_type == "uv.lock":
        deps = _parse_uv_lock(content)
        return {
            "file_type": file_type,
            "resolution_status": "lockfile",
            "resolution_notice": None,
            "total_dependencies": len(deps),
            "dependencies": deps,
            "errors": [],
        }

    if file_type == "pipfile.lock":
        deps = _parse_pipfile_lock(content)
        return {
            "file_type": file_type,
            "resolution_status": "lockfile",
            "resolution_notice": None,
            "total_dependencies": len(deps),
            "dependencies": deps,
            "errors": [],
        }

    if file_type == "pip-compile":
        deps = _parse_pip_compile(content)
        return {
            "file_type": file_type,
            "resolution_status": "lockfile",
            "resolution_notice": None,
            "total_dependencies": len(deps),
            "dependencies": deps,
            "errors": [],
        }

    # Plain requirements.txt: sanitize & safely resolve transitive tree
    safe_lines, blocked_lines = _sanitize_requirements_lines(content)
    direct_parsed = parse_requirements("\n".join(safe_lines))
    resolved = _resolve_with_pip_dry_run(safe_lines)

    if resolved is not None:
        return {
            "file_type": file_type,
            "resolution_status": "resolved",
            "resolution_notice": (
                f"Skipped {len(blocked_lines)} unsupported directive(s)."
                if blocked_lines
                else None
            ),
            "total_dependencies": len(resolved),
            "dependencies": resolved,
            "errors": direct_parsed.get("errors", []),
        }

    # Graceful fallback: direct dependencies only
    fallback_deps = [
        {**d, "is_direct": True, "introduced_by": [], "depends_on": []}
        for d in direct_parsed.get("dependencies", [])
    ]
    return {
        "file_type": file_type,
        "resolution_status": "direct_only",
        "resolution_notice": "Could not resolve full dependency tree; results cover direct dependencies only.",
        "total_dependencies": len(fallback_deps),
        "dependencies": fallback_deps,
        "errors": direct_parsed.get("errors", []),
    }