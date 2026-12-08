import json
import unittest
from unittest.mock import AsyncMock, MagicMock, patch

from backend.core.ai_advisor import generate_ai_briefing
from backend.core.github_service import build_pr_body
from backend.reports.report_exporter import generate_cyclonedx_sbom, generate_markdown_report


class TestContextSafety(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.report = {
            "summary": {"overall_risk": "HIGH", "risk_score": 50, "kev_count": 0},
            "findings": [
                {
                    "name": "requests",
                    "version": "2.28.1",
                    "vulnerable": True,
                    "vulnerabilities": [{"id": "CVE-2024-1", "cve": "CVE-2024-1", "severity": "HIGH", "summary": "Test", "fixed_version": "2.33.0"}],
                }
            ],
            "unpinned": [],
        }
        self.remediation = {
            "executive_summary": "Found 1 issue.",
            "quick_fix_command": "pip install requests==2.33.0",
            "recommendations": [{"package": "requests", "current_version": "2.28.1", "recommended_version": "2.33.0", "priority": "HIGH", "vulnerability_count": 1, "upgrade_command": "pip install requests==2.33.0", "action": "Upgrade requests"}],
        }

    def _mock_resp(self, payload: dict):
        m = MagicMock()
        m.raise_for_status = MagicMock()
        m.json.return_value = payload
        return m

    async def test_hinglish_profanity_inappropriate(self):
        resp = self._mock_resp({
            "candidates": [{"content": {"parts": [{"text": json.dumps({
                "context_status": "inappropriate",
                "headline": "Scan complete.",
                "key_risks": ["Upgrade requests."],
                "upgrade_guidance": "Test after upgrading.",
                "context_recommendations": ["Should be cleared"],
                "unpinned_note": "All pinned.",
            })}]}}]
        })
        with patch.dict("os.environ", {"GEMINI_API_KEY": "test-key"}), patch(
            "backend.core.ai_advisor.httpx.AsyncClient.post", new=AsyncMock(return_value=resp)
        ):
            res = await generate_ai_briefing(self.report, self.remediation, project_context="teri ma ki chut")
        self.assertEqual(res["context_status"], "inappropriate")
        self.assertFalse(res["context_used"])
        self.assertEqual(res["context_recommendations"], [])

    async def test_unrelated_context_unusable(self):
        resp = self._mock_resp({
            "candidates": [{"content": {"parts": [{"text": json.dumps({
                "context_status": "unusable",
                "headline": "Scan complete.",
                "key_risks": ["Upgrade requests."],
                "upgrade_guidance": "Test after upgrading.",
                "context_recommendations": [],
                "unpinned_note": "All pinned.",
            })}]}}]
        })
        with patch.dict("os.environ", {"GEMINI_API_KEY": "test-key"}), patch(
            "backend.core.ai_advisor.httpx.AsyncClient.post", new=AsyncMock(return_value=resp)
        ):
            res = await generate_ai_briefing(self.report, self.remediation, project_context="my cat blog")
        self.assertEqual(res["context_status"], "unusable")
        self.assertFalse(res["context_used"])

    async def test_security_terms_stay_ok(self):
        resp = self._mock_resp({
            "candidates": [{"content": {"parts": [{"text": json.dumps({
                "context_status": "ok",
                "headline": "Scan complete.",
                "key_risks": ["Upgrade requests."],
                "upgrade_guidance": "Test after upgrading.",
                "context_recommendations": ["Use httpx for async FastAPI."],
                "unpinned_note": "All pinned.",
            })}]}}]
        })
        with patch.dict("os.environ", {"GEMINI_API_KEY": "test-key"}), patch(
            "backend.core.ai_advisor.httpx.AsyncClient.post", new=AsyncMock(return_value=resp)
        ):
            res = await generate_ai_briefing(self.report, self.remediation, project_context="async FastAPI exploit scanner")
        self.assertEqual(res["context_status"], "ok")
        self.assertTrue(res["context_used"])
        self.assertEqual(len(res["context_recommendations"]), 1)

    async def test_missing_or_malformed_status_fails_closed(self):
        resp = self._mock_resp({
            "candidates": [{"content": {"parts": [{"text": json.dumps({
                "context_status": "maybe",
                "headline": "Scan complete.",
                "key_risks": ["Upgrade requests."],
                "upgrade_guidance": "Test.",
                "context_recommendations": ["Should be dropped"],
                "unpinned_note": "All pinned.",
            })}]}}]
        })
        with patch.dict("os.environ", {"GEMINI_API_KEY": "test-key"}), patch(
            "backend.core.ai_advisor.httpx.AsyncClient.post", new=AsyncMock(return_value=resp)
        ):
            res = await generate_ai_briefing(self.report, self.remediation, project_context="Django web app")
        self.assertEqual(res["context_status"], "unusable")
        self.assertFalse(res["context_used"])
        self.assertEqual(res["context_recommendations"], [])

    async def test_safety_block_retries_without_context(self):
        blocked = self._mock_resp({"promptFeedback": {"blockReason": "SAFETY"}, "candidates": []})
        clean = self._mock_resp({
            "candidates": [{"content": {"parts": [{"text": json.dumps({
                "context_status": "unusable",
                "headline": "Dependency-only briefing.",
                "key_risks": ["Upgrade requests."],
                "upgrade_guidance": "Test.",
                "context_recommendations": [],
                "unpinned_note": "All pinned.",
            })}]}}]
        })
        mock_post = AsyncMock(side_effect=[blocked, clean])
        with patch.dict("os.environ", {"GEMINI_API_KEY": "test-key"}), patch(
            "backend.core.ai_advisor.httpx.AsyncClient.post", new=mock_post
        ):
            res = await generate_ai_briefing(self.report, self.remediation, project_context="blocked text test")
        self.assertEqual(mock_post.await_count, 2)
        self.assertFalse(res["context_used"])
        self.assertEqual(res["headline"], "Dependency-only briefing.")

    def test_exports_and_pr_never_leak_raw_context(self):
        secret_ctx = "SECRET_CONTEXT_STRING_123"
        scan = {
            "scan_id": 1,
            "filename": "requirements.txt",
            "project_context": secret_ctx,
            "parsed": {"dependencies": [{"name": "requests", "version_specifier": "==2.28.1"}]},
            "security_report": self.report,
            "remediation": self.remediation,
            "ai_briefing": {"headline": "Safe briefing.", "key_risks": []},
        }
        md = generate_markdown_report(scan)
        sbom = json.dumps(generate_cyclonedx_sbom(scan))
        pr = build_pr_body("owner/repo", {"requests": ("2.28.1", "2.33.0")}, self.report["summary"], scan["ai_briefing"], [])
        self.assertNotIn(secret_ctx, md)
        self.assertNotIn(secret_ctx, sbom)
        self.assertNotIn(secret_ctx, pr)


if __name__ == "__main__":
    unittest.main()