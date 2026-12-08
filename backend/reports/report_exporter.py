import uuid
from datetime import datetime, timezone


def generate_cyclonedx_sbom(scan: dict) -> dict:
    filename = scan.get("filename", "requirements.txt")
    parsed_deps = scan.get("parsed", {}).get("dependencies", [])
    security_report = scan.get("security_report", {})
    findings = security_report.get("findings", [])
    supply_chain = security_report.get("supply_chain", {})

    mal_by_pkg = {
        m["package"].lower(): m.get("advisory_id", "MAL-UNKNOWN")
        for m in supply_chain.get("malicious", [])
        if m.get("package")
    }
    typo_by_pkg = {
        t["package"].lower(): t.get("possible_typosquat_of", "")
        for t in supply_chain.get("typosquats", [])
        if t.get("package") and t.get("possible_typosquat_of")
    }
    risk_by_pkg = {
        f["name"].lower(): f["upgrade_risk"]["level"]
        for f in findings
        if isinstance(f.get("upgrade_risk"), dict) and f["upgrade_risk"].get("level")
    }

    components = []
    dep_refs: dict[str, str] = {}

    for dep in parsed_deps:
        name = dep["name"]
        spec = (dep.get("version_specifier") or "").strip()
        version = spec[2:].strip() if spec.startswith("==") else (spec or "unspecified")
        purl = f"pkg:pypi/{name}@{version}" if spec.startswith("==") else f"pkg:pypi/{name}"

        dep_refs[name.lower()] = purl
        comp = {
            "type": "library",
            "bom-ref": purl,
            "name": name,
            "version": version,
            "purl": purl,
        }

        props = []
        lname = name.lower()
        if lname in mal_by_pkg:
            props.append({"name": "depguard:malicious", "value": str(mal_by_pkg[lname])})
        if lname in risk_by_pkg:
            props.append({"name": "depguard:upgrade-risk", "value": str(risk_by_pkg[lname])})
        if lname in typo_by_pkg:
            props.append({"name": "depguard:typosquat-of", "value": str(typo_by_pkg[lname])})
        if props:
            comp["properties"] = props

        components.append(comp)

    vulnerabilities = []
    for pkg in findings:
        if not pkg.get("vulnerable"):
            continue
        ref = dep_refs.get(pkg["name"].lower(), f"pkg:pypi/{pkg['name']}@{pkg['version']}")
        for v in pkg.get("vulnerabilities", []):
            vid = v.get("id", "UNKNOWN")
            cve = v.get("cve") or vid
            fixed = v.get("fixed_version")
            vuln_entry = {
                "id": cve,
                "source": {
                    "name": "OSV",
                    "url": f"https://osv.dev/vulnerability/{vid}",
                },
                "ratings": [{"severity": (v.get("severity") or "unknown").lower()}],
                "description": v.get("summary") or "",
                "affects": [{"ref": ref}],
            }
            vuln_entry["properties"] = [
                {"name": "depguard:in_kev", "value": str(bool(v.get("in_kev"))).lower()},
                {"name": "depguard:epss_score", "value": str(v.get("epss_score") if v.get("epss_score") is not None else "unknown")},
            ]
            if fixed:
                vuln_entry["recommendation"] = f"Upgrade {pkg['name']} to version {fixed}"
            vulnerabilities.append(vuln_entry)

    sbom_dependencies = []
    for dep in parsed_deps:
        ref = dep_refs.get(dep["name"].lower())
        if not ref:
            continue
        depends_on_refs = [
            dep_refs[child.lower()]
            for child in dep.get("depends_on", [])
            if child.lower() in dep_refs
        ]
        sbom_dependencies.append({"ref": ref, "dependsOn": depends_on_refs})

    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "serialNumber": f"urn:uuid:{uuid.uuid4()}",
        "version": 1,
        "metadata": {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "tools": [
                {
                    "vendor": "DepGuard AI",
                    "name": "DepGuard Scanner",
                    "version": "0.1.0",
                }
            ],
            "component": {
                "type": "application",
                "name": filename,
            },
        },
        "components": components,
        "vulnerabilities": vulnerabilities,
        "dependencies": sbom_dependencies,
    }


def generate_markdown_report(scan: dict) -> str:
    filename = scan.get("filename", "requirements.txt")
    security_report = scan.get("security_report", {})
    summary = security_report.get("summary", {})
    supply_chain = security_report.get("supply_chain", {})
    remediation = scan.get("remediation", {})
    ai_briefing = scan.get("ai_briefing") or {}

    lines = [
        f"# DepGuard AI Security Report — `{filename}`",
        "",
        f"- **Scan ID:** {scan.get('scan_id', 'N/A')}",
        f"- **Overall Risk:** {summary.get('overall_risk', 'UNKNOWN')}",
        f"- **Risk Score:** {summary.get('risk_score', 'N/A')}/100 (Actively exploited: {summary.get('kev_count', 0)})",
        f"- **Packages Checked:** {summary.get('total_checked', 0)} ({summary.get('direct_checked', 0)} direct, {summary.get('transitive_checked', 0)} transitive; unpinned skipped: {summary.get('unpinned_skipped', 0)})",
        f"- **Vulnerable Packages:** {summary.get('vulnerable_packages', 0)}",
        f"- **Total Unique Vulnerabilities:** {summary.get('total_vulnerabilities', 0)}",
        "",
    ]

    malicious = supply_chain.get("malicious", [])
    typosquats = supply_chain.get("typosquats", [])
    if malicious or typosquats:
        lines.extend(["## Supply chain alerts", ""])
        for m in malicious:
            lines.append(
                f"- **Malicious package (`{m.get('package')}=={m.get('installed_version')}` — `{m.get('advisory_id')}`):** "
                f"{m.get('summary', '')} {m.get('recommendation', '')}"
            )
        for t in typosquats:
            lines.append(
                f"- **Typosquat warning (`{t.get('package')}` — {t.get('confidence', 'medium')} confidence):** "
                f"{t.get('reason', '')}"
            )
        lines.append("")

    breaking = supply_chain.get("breaking_changes", [])
    if breaking:
        lines.extend(["## Upgrade risks", ""])
        for b in breaking:
            risk = b.get("upgrade_risk") or {}
            reasons = "; ".join(risk.get("reasons") or [])
            alt = b.get("alternative")
            alt_text = f" Smallest safe: `{alt['version']}`." if alt and alt.get("version") else ""
            note = f" {b['upgrade_note']}" if b.get("upgrade_note") else ""
            lines.append(
                f"- **`{b.get('package')}`** (`{b.get('installed_version')}` -> `{b.get('latest_fixed_version')}`, "
                f"risk: `{risk.get('level', 'review')}`): {reasons}.{alt_text}{note}"
            )
        lines.append("")

    if ai_briefing.get("headline"):
        lines.extend([
            "## Security Briefing",
            ai_briefing["headline"],
            "",
        ])
        for risk in ai_briefing.get("key_risks", []):
            lines.append(f"- {risk}")
        lines.append("")

    if remediation.get("quick_fix_command"):
        lines.extend([
            "## Quick Fix Command",
            "```bash",
            remediation["quick_fix_command"],
            "```",
            "",
        ])

    if remediation.get("quick_fix_command_minimal") and remediation.get("quick_fix_command_minimal") != remediation.get("quick_fix_command"):
        lines.extend([
            "## Smallest Safe Fix Command",
            "```bash",
            remediation["quick_fix_command_minimal"],
            "```",
            "",
        ])

    recs = remediation.get("recommendations", [])
    if recs:
        lines.extend([
            "## Upgrade Recommendations",
            "| Package | Current | Recommended | Priority | Issues |",
            "| --- | --- | --- | --- | --- |",
        ])
        for r in recs:
            lines.append(
                f"| {r['package']} | {r['current_version']} | {r.get('recommended_version') or 'N/A'} | {r['priority']} | {r['vulnerability_count']} |"
            )
        lines.append("")

    return "\n".join(lines)