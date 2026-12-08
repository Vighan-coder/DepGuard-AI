from packaging.version import Version, InvalidVersion


def _pick_highest_version(versions: list[str]) -> str | None:
    valid: list[tuple[Version, str]] = []
    for v in versions:
        try:
            valid.append((Version(v), v))
        except InvalidVersion:
            continue
    if not valid:
        return None
    valid.sort(key=lambda item: item[0], reverse=True)
    return valid[0][1]


def _get_priority(vulns: list[dict]) -> str:
    if any(v.get("in_kev") for v in vulns):
        return "CRITICAL"
    severities = {v.get("severity", "").upper() for v in vulns}
    if "CRITICAL" in severities or any((v.get("epss_score") or 0) >= 0.5 for v in vulns):
        return "CRITICAL"
    if "HIGH" in severities or any((v.get("epss_score") or 0) >= 0.1 for v in vulns) or len(vulns) >= 3:
        return "HIGH"
    if "MODERATE" in severities or "MEDIUM" in severities or len(vulns) >= 1:
        return "MEDIUM"
    return "LOW"


def generate_remediation_plan(security_report: dict) -> dict:
    findings = security_report.get("findings", [])
    summary = security_report.get("summary", {})
    supply_chain = security_report.get("supply_chain", {})
    malicious_list = supply_chain.get("malicious", [])
    malicious_names = {m["package"].lower() for m in malicious_list}

    recommendations = []
    upgrade_targets = []
    minimal_upgrade_targets = []

    # Malicious packages: removal only, never suggest a fixed version
    for mal in malicious_list:
        pkg_name = mal["package"]
        recommendations.append({
            "package": pkg_name,
            "current_version": mal.get("installed_version"),
            "recommended_version": None,
            "minimal_safe_version": None,
            "is_direct": mal.get("is_direct", True),
            "introduced_by": mal.get("introduced_by", []),
            "priority": "CRITICAL",
            "vulnerability_count": 1,
            "upgrade_command": f"pip uninstall -y {pkg_name}",
            "action": f"Remove {pkg_name} from your environment and requirements.txt immediately ({mal.get('advisory_id')}). {mal.get('recommendation')}",
            "malicious": True,
        })

    for pkg in findings:
        if not pkg.get("vulnerable"):
            continue
        if pkg["name"].lower() in malicious_names:
            continue

        vulns = pkg.get("vulnerabilities", [])
        fixed_candidates = [v["fixed_version"] for v in vulns if v.get("fixed_version")]
        recommended_version = pkg.get("fixed_version") or _pick_highest_version(fixed_candidates)
        minimal_version = pkg.get("minimal_safe_version") or recommended_version
        priority = _get_priority(vulns)
        is_direct = pkg.get("is_direct", True)
        introduced_by = pkg.get("introduced_by", [])
        direct_parent = introduced_by[0] if introduced_by else None

        cves = [v["cve"] or v["id"] for v in vulns[:3]]
        cve_preview = ", ".join(cves) + (f" (+{len(vulns) - 3} more)" if len(vulns) > 3 else "")

        if recommended_version:
            if is_direct or not direct_parent:
                upgrade_cmd = f"pip install {pkg['name']}=={recommended_version}"
                upgrade_targets.append(f"{pkg['name']}=={recommended_version}")
                minimal_upgrade_targets.append(f"{pkg['name']}=={minimal_version}")
                action = f"Upgrade {pkg['name']} from {pkg['version']} to {recommended_version} to patch {len(vulns)} issue(s): {cve_preview}."
            else:
                upgrade_cmd = f"pip install --upgrade {direct_parent} {pkg['name']}>={recommended_version}"
                upgrade_targets.append(f"{pkg['name']}>={recommended_version}")
                minimal_upgrade_targets.append(f"{pkg['name']}>={minimal_version}")
                action = (
                    f"{pkg['name']}=={pkg['version']} is pulled in by {direct_parent}. "
                    f"Upgrade {direct_parent} or constrain {pkg['name']}>={recommended_version} to patch {cve_preview}."
                )
        else:
            upgrade_cmd = None
            action = f"No automatic PyPI fix version found for {pkg['name']}=={pkg['version']} ({cve_preview}). Review advisories manually."

        recommendations.append({
            "package": pkg["name"],
            "current_version": pkg["version"],
            "recommended_version": recommended_version,
            "minimal_safe_version": minimal_version,
            "upgrade_risk": pkg.get("upgrade_risk"),
            "is_direct": is_direct,
            "introduced_by": introduced_by,
            "priority": priority,
            "vulnerability_count": len(vulns),
            "upgrade_command": upgrade_cmd,
            "action": action,
        })

    priority_order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}
    recommendations.sort(key=lambda r: (0 if r.get("malicious") else 1, priority_order.get(r["priority"], 4)))

    quick_fix_command = f"pip install {' '.join(upgrade_targets)}" if upgrade_targets else None
    quick_fix_command_minimal = f"pip install {' '.join(minimal_upgrade_targets)}" if minimal_upgrade_targets else None

    total_vulns = summary.get("total_vulnerabilities", 0)
    vuln_pkgs = summary.get("vulnerable_packages", 0)
    if malicious_list:
        executive_summary = (
            f"Detected {len(malicious_list)} malicious package(s) and {total_vulns} vulnerability(ies). "
            f"Overall risk is CRITICAL. Remove malicious packages immediately."
        )
    elif total_vulns == 0:
        executive_summary = "No known vulnerabilities were found in your dependencies."
    else:
        executive_summary = (
            f"Found {total_vulns} unique vulnerability(ies) across {vuln_pkgs} package(s). "
            f"Overall risk is {summary.get('overall_risk', 'UNKNOWN')}."
        )
        if quick_fix_command:
            executive_summary += " Run the fix command to patch fixable packages."

    return {
        "executive_summary": executive_summary,
        "quick_fix_command": quick_fix_command,
        "quick_fix_command_minimal": quick_fix_command_minimal,
        "recommendations": recommendations,
    }