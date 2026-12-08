from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any, Callable, Iterable
from packaging.version import InvalidVersion, Version

MALICIOUS_RECOMMENDATION = (
    "Remove this package now. If it was ever installed in a real environment, "
    "assume credentials and tokens on that machine were exposed: rotate API keys, "
    "cloud credentials, SSH keys, and CI secrets."
)

DATA_PATH = Path(__file__).resolve().parents[1] / "data" / "top_pypi_packages.json"

AFFIXES = ("python-", "py-", "-python", "-py", "-lib", "-official", "-api")

LEGIT_LOOKALIKES: set[tuple[str, str]] = {
    ("pyyaml", "yaml"),
    ("pillow", "pil"),
    ("python-dateutil", "dateutil"),
    ("beautifulsoup4", "bs4"),
    ("msgpack", "msgpack-python"),
    ("opencv-python", "opencv"),
    ("pyjwt", "jwt"),
    ("psycopg2", "psycopg2-binary"),
    ("scikit-learn", "sklearn"),
}


def normalize_name(name: str) -> str:
    return re.sub(r"[-_.]+", "-", (name or "")).lower().strip("-")


def safe_version(ver: str | None) -> Version | None:
    if not ver:
        return None
    try:
        return Version(str(ver).strip().lstrip("v="))
    except InvalidVersion:
        return None


def load_top_pypi_packages(path: Path = DATA_PATH) -> list[str]:
    if not path.exists():
        return []
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        if isinstance(data, list):
            return [normalize_name(str(x)) for x in data if x]
    except Exception:
        pass
    return []


def damerau_levenshtein(a: str, b: str) -> int:
    la, lb = len(a), len(b)
    if a == b:
        return 0
    if la == 0:
        return lb
    if lb == 0:
        return la
    d = [[0] * (lb + 1) for _ in range(la + 1)]
    for i in range(la + 1):
        d[i][0] = i
    for j in range(lb + 1):
        d[0][j] = j
    for i in range(1, la + 1):
        for j in range(1, lb + 1):
            cost = 0 if a[i - 1] == b[j - 1] else 1
            d[i][j] = min(
                d[i - 1][j] + 1,
                d[i][j - 1] + 1,
                d[i - 1][j - 1] + cost,
            )
            if i > 1 and j > 1 and a[i - 1] == b[j - 2] and a[i - 2] == b[j - 1]:
                d[i][j] = min(d[i][j], d[i - 2][j - 2] + cost)
    return d[la][lb]


def _is_adjacent_swap(a: str, b: str) -> bool:
    if len(a) != len(b) or a == b:
        return False
    diffs = [i for i in range(len(a)) if a[i] != b[i]]
    return len(diffs) == 2 and diffs[1] == diffs[0] + 1 and a[diffs[0]] == b[diffs[1]] and a[diffs[1]] == b[diffs[0]]


def _homoglyph_canonical(s: str) -> str:
    s = s.replace("rn", "m").replace("vv", "w")
    return s.translate(str.maketrans({"1": "l", "i": "l", "0": "o", "4": "a", "3": "e", "5": "s"}))


def _is_homoglyph_match(pkg: str, target: str) -> bool:
    if pkg == target:
        return False
    return _homoglyph_canonical(pkg) == _homoglyph_canonical(target)


def _is_affix_match(pkg: str, target: str) -> bool:
    if pkg == target:
        return False
    if pkg == f"{target}s" or target == f"{pkg}s":
        return True
    for aff in AFFIXES:
        if aff.endswith("-") and (pkg == aff + target or target == aff + pkg):
            return True
        if aff.startswith("-") and (pkg == target + aff or target == pkg + aff):
            return True
    return False


def _is_internal_or_private(dep: dict[str, Any], internal_prefixes: Iterable[str] = ()) -> bool:
    raw = str(dep.get("raw_line") or dep.get("source") or "").strip().lower()
    if any(tok in raw for tok in ("-e ", "--editable", "git+", "http://", "https://", "--index-url", "--extra-index-url", "file://")):
        return True
    if raw.startswith(("./", "../", "/")):
        return True
    norm = normalize_name(dep.get("name", ""))
    for prefix in internal_prefixes:
        if prefix and norm.startswith(normalize_name(prefix)):
            return True
    return False


def _pair_is_legit_lookalike(a: str, b: str, top_set: set[str]) -> bool:
    na, nb = normalize_name(a), normalize_name(b)
    if (na, nb) in LEGIT_LOOKALIKES or (nb, na) in LEGIT_LOOKALIKES:
        return True
    if na in top_set and nb in top_set and damerau_levenshtein(na, nb) <= 1:
        return True
    return False


def check_typosquats(
    dependencies: list[dict[str, Any]],
    top_packages: list[str] | None = None,
    allowlist: Iterable[str] = (),
    dismissed: Iterable[str] = (),
    internal_prefixes: Iterable[str] = (),
) -> list[dict[str, Any]]:
    top_list = [normalize_name(p) for p in (top_packages if top_packages is not None else load_top_pypi_packages())]
    if not top_list:
        return []

    top_set = set(top_list)
    top_1000 = set(top_list[:1000])
    ignored = {normalize_name(x) for x in allowlist} | {normalize_name(x) for x in dismissed}

    findings: list[dict[str, Any]] = []
    seen_pkgs: set[str] = set()

    for dep in dependencies:
        if not dep.get("is_direct", True):
            continue
        if _is_internal_or_private(dep, internal_prefixes):
            continue
        pkg = normalize_name(dep.get("name", ""))
        if not pkg or pkg in seen_pkgs or pkg in top_set or pkg in ignored:
            continue
        seen_pkgs.add(pkg)

        best_match: dict[str, Any] | None = None
        best_rank = 99

        for target in top_list:
            if _pair_is_legit_lookalike(pkg, target, top_set):
                continue

            tlen = len(target)
            if abs(len(pkg) - tlen) > 10:
                continue

            conf: str | None = None
            reason = ""
            rank = 99

            if _is_homoglyph_match(pkg, target):
                conf = "high" if target in top_1000 else "medium"
                reason = "Visual/homoglyph similarity"
                rank = 1 if conf == "high" else 2
            elif tlen >= 5 and _is_adjacent_swap(pkg, target):
                conf = "high" if target in top_1000 else "medium"
                reason = "Adjacent character swap"
                rank = 1 if conf == "high" else 2
            elif tlen >= 5 and damerau_levenshtein(pkg, target) == 1:
                conf = "medium"
                reason = "Edit distance 1 from popular package"
                rank = 2
            elif _is_affix_match(pkg, target):
                conf = "low"
                reason = "Common prefix/suffix variation"
                rank = 3
            elif tlen >= 9 and damerau_levenshtein(pkg, target) == 2:
                conf = "low"
                reason = "Edit distance 2 from popular package"
                rank = 3

            if conf and rank < best_rank:
                best_rank = rank
                best_match = {
                    "package": dep.get("name", pkg),
                    "normalized_package": pkg,
                    "possible_typosquat_of": target,
                    "confidence": conf,
                    "reason": f"Possible typosquat of {target} ({reason.lower()})",
                }
                if rank == 1:
                    break

        if best_match:
            findings.append(best_match)

    return findings


def _mal_applies_to_version(vuln: dict[str, Any], installed_version: str) -> bool:
    inst = safe_version(installed_version)
    affected = vuln.get("affected") or []
    if not affected:
        return True

    has_any_constraint = False
    for aff in affected:
        versions = aff.get("versions") or []
        ranges = aff.get("ranges") or []
        if versions or ranges:
            has_any_constraint = True

        if versions:
            if installed_version in versions:
                return True
            if inst is not None and any(safe_version(v) == inst for v in versions):
                return True

        for r in ranges:
            events = r.get("events") or []
            if not events or inst is None:
                continue
            active = False
            for ev in events:
                if "introduced" in ev:
                    intro = ev["introduced"]
                    if intro == "0":
                        active = True
                    else:
                        iv = safe_version(intro)
                        if iv is not None and inst >= iv:
                            active = True
                if "fixed" in ev:
                    fv = safe_version(ev["fixed"])
                    if fv is not None and inst >= fv:
                        active = False
                if "last_affected" in ev:
                    lv = safe_version(ev["last_affected"])
                    if lv is not None and inst > lv:
                        active = False
            if active:
                return True

    return not has_any_constraint


def extract_malicious_advisories(
    package_name: str,
    installed_version: str,
    raw_vulns: list[dict[str, Any]],
    is_direct: bool = True,
    introduced_by: list[str] | None = None,
    detail_fetcher: Callable[[str], dict[str, Any] | None] | None = None,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    malicious: list[dict[str, Any]] = []
    normal: list[dict[str, Any]] = []

    for vuln in raw_vulns:
        vid = str(vuln.get("id") or "")
        if not vid.startswith("MAL-"):
            normal.append(vuln)
            continue

        full_vuln = vuln
        if detail_fetcher and not vuln.get("summary") and not vuln.get("affected"):
            try:
                fetched = detail_fetcher(vid)
                if isinstance(fetched, dict):
                    full_vuln = {**vuln, **fetched}
            except Exception:
                pass

        if not _mal_applies_to_version(full_vuln, installed_version):
            continue

        refs = [
            r.get("url")
            for r in (full_vuln.get("references") or [])
            if isinstance(r, dict) and r.get("url")
        ]
        summary = full_vuln.get("summary") or full_vuln.get("details") or f"Malicious package advisory {vid} reported."
        malicious.append(
            {
                "package": package_name,
                "installed_version": installed_version,
                "advisory_id": vid,
                "summary": str(summary)[:500],
                "references": refs[:5],
                "is_direct": is_direct,
                "introduced_by": introduced_by or [],
                "recommendation": MALICIOUS_RECOMMENDATION,
            }
        )

    return malicious, normal


def _extract_fixed_versions_for_vuln(vuln: dict[str, Any]) -> list[str]:
    fixed: list[str] = []
    for aff in vuln.get("affected") or []:
        for r in aff.get("ranges") or []:
            for ev in r.get("events") or []:
                if "fixed" in ev and ev["fixed"]:
                    fixed.append(str(ev["fixed"]))
    return fixed


def compute_upgrade_risk(
    installed_version: str,
    target_version: str,
    releases_skipped: int | None = None,
) -> dict[str, Any]:
    inst = safe_version(installed_version)
    tgt = safe_version(target_version)
    if inst is None or tgt is None:
        return {"level": "low", "reasons": []}

    reasons: list[str] = []
    major_diff = tgt.major - inst.major

    if major_diff >= 2:
        reasons.append(f"Major version jump of {major_diff} ({inst.major}.x to {tgt.major}.x)")
        if releases_skipped is not None and releases_skipped >= 30:
            reasons.append(f"{releases_skipped} releases skipped")
        return {"level": "high", "reasons": reasons}

    if major_diff == 1:
        reasons.append(f"Major version bump ({inst.major}.x to {tgt.major}.x)")
    elif inst.major == 0 and tgt.major == 0 and tgt.minor > inst.minor:
        reasons.append(f"0.x minor version bump ({inst.major}.{inst.minor} to {tgt.major}.{tgt.minor})")

    if releases_skipped is not None and releases_skipped >= 30:
        reasons.append(f"{releases_skipped} releases skipped")

    if reasons:
        return {"level": "review", "reasons": reasons}

    return {"level": "low", "reasons": []}


def assess_breaking_changes(
    package_name: str,
    installed_version: str,
    vulns: list[dict[str, Any]],
    latest_fixed_version: str | None = None,
    verify_version_fn: Callable[[str, str], bool] | None = None,
    release_count_fn: Callable[[str, str, str], int | None] | None = None,
) -> dict[str, Any]:
    inst = safe_version(installed_version)
    all_fixed_strs: list[str] = []
    per_vuln_choices: list[list[Version]] = []

    for v in vulns:
        raw_fixed = _extract_fixed_versions_for_vuln(v)
        all_fixed_strs.extend(raw_fixed)
        parsed = [sv for sv in (safe_version(x) for x in raw_fixed) if sv is not None]
        if inst is not None:
            parsed = [sv for sv in parsed if sv > inst]
        if parsed:
            per_vuln_choices.append(sorted(set(parsed)))

    if not latest_fixed_version and all_fixed_strs:
        parsed_all = sorted({sv for sv in (safe_version(x) for x in all_fixed_strs) if sv is not None})
        latest_fixed_version = str(parsed_all[-1]) if parsed_all else None

    if not latest_fixed_version:
        return {
            "latest_fixed_version": None,
            "minimal_safe_version": None,
            "upgrade_risk": {"level": "low", "reasons": []},
            "alternative": None,
        }

    # Pick lowest fixed per vuln (preferring same major), then take max across vulns
    candidate_versions: list[Version] = []
    for choices in per_vuln_choices:
        same_major = [c for c in choices if inst is not None and c.major == inst.major]
        candidate_versions.append(same_major[0] if same_major else choices[0])

    minimal_candidate: str = str(max(candidate_versions)) if candidate_versions else latest_fixed_version

    # Verify minimal candidate against OSV if verifier provided
    if verify_version_fn is not None:
        sorted_all = sorted({sv for sv in (safe_version(x) for x in all_fixed_strs) if sv is not None})
        min_v = safe_version(minimal_candidate)
        candidates_to_try = [str(sv) for sv in sorted_all if min_v is None or sv >= min_v]
        if latest_fixed_version not in candidates_to_try:
            candidates_to_try.append(latest_fixed_version)

        verified = latest_fixed_version
        for cand in candidates_to_try:
            if verify_version_fn(package_name, cand):
                verified = cand
                break
        minimal_candidate = verified

    skipped_latest = release_count_fn(package_name, installed_version, latest_fixed_version) if release_count_fn else None
    latest_risk = compute_upgrade_risk(installed_version, latest_fixed_version, skipped_latest)

    alternative = None
    if minimal_candidate != latest_fixed_version:
        skipped_min = release_count_fn(package_name, installed_version, minimal_candidate) if release_count_fn else None
        min_risk = compute_upgrade_risk(installed_version, minimal_candidate, skipped_min)
        rank = {"low": 0, "review": 1, "high": 2}
        if rank[min_risk["level"]] < rank[latest_risk["level"]]:
            alternative = {"version": minimal_candidate, "risk": min_risk}

    return {
        "latest_fixed_version": latest_fixed_version,
        "minimal_safe_version": minimal_candidate,
        "upgrade_risk": latest_risk,
        "alternative": alternative,
    }