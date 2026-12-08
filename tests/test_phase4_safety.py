import json
import unittest
from unittest.mock import AsyncMock, MagicMock, patch

from backend.core.ai_advisor import explain_upgrade_risks
from backend.core.supply_chain import (
    assess_breaking_changes,
    check_typosquats,
    compute_upgrade_risk,
    extract_malicious_advisories,
)
from backend.reports.report_exporter import generate_cyclonedx_sbom, generate_markdown_report


class TestPhase4Safety(unittest.IsolatedAsyncioTestCase):
    def test_upgrade_risk_levels(self):
        self.assertEqual(compute_upgrade_risk("1.2.0", "2.0.0")["level"], "review")
        self.assertEqual(compute_upgrade_risk("1.0.0", "4.0.0")["level"], "high")
        self.assertEqual(compute_upgrade_risk("1.2.0", "1.2.5")["level"], "low")
        self.assertEqual(compute_upgrade_risk("0.9.0", "0.10.0")["level"], "review")

    def test_minimal_safe_version_verification_and_fallback(self):
        vulns = [
            {
                "id": "CVE-1",
                "affected": [
                    {"ranges": [{"events": [{"introduced": "0"}, {"fixed": "1.5.0"}, {"fixed": "2.0.0"}]}]}
                ],
            }
        ]
        res_clean = assess_breaking_changes(
            "demo",
            "1.0.0",
            vulns,
            latest_fixed_version="2.0.0",
            verify_version_fn=lambda p, v: v == "1.5.0",
        )
        self.assertEqual(res_clean["minimal_safe_version"], "1.5.0")
        self.assertIsNotNone(res_clean["alternative"])

        res_dirty = assess_breaking_changes(
            "demo",
            "1.0.0",
            vulns,
            latest_fixed_version="2.0.0",
            verify_version_fn=lambda p, v: v == "2.0.0",
        )
        self.assertEqual(res_dirty["minimal_safe_version"], "2.0.0")

    def test_malicious_advisory_handling(self):
        raw = [
            {"id": "MAL-2025-1234", "affected": [{"versions": ["1.0.0"]}]},
            {"id": "MAL-2025-9999", "affected": [{"versions": ["9.9.9"]}]},
            {"id": "CVE-2024-0001", "summary": "Normal CVE"},
        ]
        mal, norm = extract_malicious_advisories(
            "badpkg",
            "1.0.0",
            raw,
            is_direct=True,
            detail_fetcher=lambda vid: (_ for _ in ()).throw(RuntimeError("offline")),
        )
        self.assertEqual(len(mal), 1)
        self.assertEqual(mal[0]["advisory_id"], "MAL-2025-1234")
        self.assertIn("rotate API keys", mal[0]["recommendation"])
        self.assertEqual([v["id"] for v in norm], ["CVE-2024-0001"])

    def test_typosquat_true_positives_and_guards(self):
        top = ["requests", "pyyaml", "pillow", "numpy", "flask", "fastapi", "python-dateutil"]
        deps = [
            {"name": "reqeusts", "is_direct": True},
            {"name": "requestss", "is_direct": True},
            {"name": "pyy4ml", "is_direct": True},
            {"name": "requests", "is_direct": True},
            {"name": "yaml", "is_direct": True},
            {"name": "reqeusts-trans", "is_direct": False},
            {"name": "internal-reqeusts", "is_direct": True, "raw_line": "-e git+https://example.com/repo.git"},
            {"name": "flsak", "is_direct": True},
        ]
        findings = check_typosquats(deps, top_packages=top, dismissed=["flsak"])
        found_pkgs = {f["normalized_package"]: f for f in findings}
        self.assertIn("reqeusts", found_pkgs)
        self.assertIn("requestss", found_pkgs)
        self.assertIn("pyy4ml", found_pkgs)
        self.assertNotIn("requests", found_pkgs)
        self.assertNotIn("yaml", found_pkgs)
        self.assertNotIn("reqeusts-trans", found_pkgs)
        self.assertNotIn("internal-reqeusts", found_pkgs)
        self.assertNotIn("flsak", found_pkgs)

    async def test_ai_upgrade_explanation_fallback_and_validation(self):
        bumps = [{"package": "pillow", "installed_version": "9.3.0", "target_version": "13.0.0", "risk_level": "high"}]
        with patch.dict("os.environ", {"GEMINI_API_KEY": ""}):
            res = await explain_upgrade_risks(bumps, "FastAPI API")
        note = res["pillow"]["note"]
        self.assertIn("separate branch", note)
        for forbidden in ("fallback", ".env", "GEMINI_API_KEY"):
            self.assertNotIn(forbidden, note)

        bad_resp = MagicMock()
        bad_resp.raise_for_status = MagicMock()
        bad_resp.json.return_value = {"candidates": [{"content": {"parts": [{"text": "not-json"}]}}]}
        with patch.dict("os.environ", {"GEMINI_API_KEY": "test-key"}), patch(
            "backend.core.ai_advisor.httpx.AsyncClient.post", new=AsyncMock(return_value=bad_resp)
        ):
            res_bad = await explain_upgrade_risks(bumps, "FastAPI API")
        self.assertIn("separate branch", res_bad["pillow"]["note"])

    def test_backward_compatibility_and_exports(self):
        # Old scan without supply_chain must still export cleanly
        legacy_scan = {
            "scan_id": 1,
            "filename": "requirements.txt",
            "parsed": {"dependencies": [{"name": "requests", "version_specifier": "==2.28.1"}]},
            "security_report": {"summary": {"overall_risk": "MEDIUM"}, "findings": []},
            "remediation": {"recommendations": []},
        }
        self.assertIn("DepGuard AI Security Report", generate_markdown_report(legacy_scan))
        self.assertEqual(generate_cyclonedx_sbom(legacy_scan)["specVersion"], "1.5")

        # Phase 4 scan with supply_chain fields
        phase4_scan = {
            "scan_id": 2,
            "filename": "requirements.txt",
            "parsed": {
                "dependencies": [
                    {"name": "pillow", "version_specifier": "==9.3.0"},
                    {"name": "evilpkg", "version_specifier": "==0.1.0"},
                    {"name": "reqeusts", "version_specifier": "==2.31.0"},
                ]
            },
            "security_report": {
                "summary": {"overall_risk": "CRITICAL", "risk_score": 100, "kev_count": 0},
                "findings": [
                    {
                        "name": "pillow",
                        "version": "9.3.0",
                        "vulnerable": True,
                        "vulnerabilities": [{"id": "CVE-2024-1", "severity": "CRITICAL"}],
                        "upgrade_risk": {"level": "high", "reasons": ["Major version jump of 4"]},
                    }
                ],
                "supply_chain": {
                    "malicious": [
                        {
                            "package": "evilpkg",
                            "installed_version": "0.1.0",
                            "advisory_id": "MAL-2025-1",
                            "summary": "Steals tokens",
                            "recommendation": "Remove immediately.",
                        }
                    ],
                    "typosquats": [
                        {
                            "package": "reqeusts",
                            "possible_typosquat_of": "requests",
                            "confidence": "high",
                            "reason": "Possible typosquat of requests",
                        }
                    ],
                    "breaking_changes": [
                        {
                            "package": "pillow",
                            "installed_version": "9.3.0",
                            "latest_fixed_version": "13.0.0",
                            "upgrade_risk": {"level": "high", "reasons": ["Major version jump of 4"]},
                        }
                    ],
                },
            },
            "remediation": {"recommendations": []},
        }
        md = generate_markdown_report(phase4_scan)
        self.assertIn("Supply chain alerts", md)
        self.assertIn("Upgrade risks", md)

        sbom = generate_cyclonedx_sbom(phase4_scan)
        self.assertEqual(sbom["bomFormat"], "CycloneDX")
        self.assertEqual(sbom["specVersion"], "1.5")
        props_by_name = {
            c["name"]: {p["name"]: p["value"] for p in c.get("properties", [])}
            for c in sbom["components"]
        }
        self.assertEqual(props_by_name["evilpkg"]["depguard:malicious"], "MAL-2025-1")
        self.assertEqual(props_by_name["pillow"]["depguard:upgrade-risk"], "high")
        self.assertEqual(props_by_name["reqeusts"]["depguard:typosquat-of"], "requests")


if __name__ == "__main__":
    unittest.main()