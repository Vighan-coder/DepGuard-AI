import os
import unittest
from unittest.mock import AsyncMock, MagicMock, patch
import httpx

from backend.core import ai_advisor

SAMPLE_REPORT = {
    "summary": {
        "total_checked": 1,
        "unpinned_skipped": 0,
        "vulnerable_packages": 1,
        "total_vulnerabilities": 1,
        "overall_risk": "HIGH",
    },
    "findings": [
        {
            "name": "requests",
            "version": "2.28.1",
            "vulnerable": True,
            "vulnerability_count": 1,
            "vulnerabilities": [
                {
                    "id": "GHSA-j8r2-6x86-q33q",
                    "cve": "CVE-2023-32681",
                    "severity": "MODERATE",
                    "summary": "Unintended leak of Proxy-Authorization header",
                    "fixed_version": "2.31.0",
                }
            ],
        }
    ],
    "unpinned": [],
}

SAMPLE_REMEDIATION = {
    "executive_summary": "Found 1 unique vulnerability(ies) across 1 package(s). Overall risk is HIGH.",
    "quick_fix_command": "pip install requests==2.31.0",
    "recommendations": [
        {
            "package": "requests",
            "current_version": "2.28.1",
            "recommended_version": "2.31.0",
            "priority": "MEDIUM",
            "vulnerability_count": 1,
            "upgrade_command": "pip install requests==2.31.0",
            "action": "Upgrade requests from 2.28.1 to 2.31.0 to patch 1 issue(s): CVE-2023-32681.",
        }
    ],
}


class TestAIAdvisorFallback(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        ai_advisor._AI_CACHE.clear()

    async def test_no_api_key_uses_fallback(self):
        with patch.dict(os.environ, {"GEMINI_API_KEY": ""}, clear=False):
            result = await ai_advisor.generate_ai_briefing(SAMPLE_REPORT, SAMPLE_REMEDIATION)
        self.assertEqual(result["source"], "fallback")
        self.assertFalse(result["enabled"])
        self.assertEqual(result["fallback_reason"], "GEMINI_API_KEY not configured")

    async def test_quota_429_uses_fallback(self):
        mock_response = MagicMock(status_code=429)
        http_err = httpx.HTTPStatusError("429 Too Many Requests", request=MagicMock(), response=mock_response)

        with patch.dict(os.environ, {"GEMINI_API_KEY": "fake-key"}, clear=False):
            with patch("httpx.AsyncClient.post", new=AsyncMock(side_effect=http_err)):
                result = await ai_advisor.generate_ai_briefing(SAMPLE_REPORT, SAMPLE_REMEDIATION)

        self.assertEqual(result["source"], "fallback")
        self.assertFalse(result["enabled"])
        self.assertEqual(result["fallback_reason"], "Gemini HTTP 429")

    async def test_server_500_uses_fallback(self):
        mock_response = MagicMock(status_code=500)
        http_err = httpx.HTTPStatusError("500 Internal Server Error", request=MagicMock(), response=mock_response)

        with patch.dict(os.environ, {"GEMINI_API_KEY": "fake-key"}, clear=False):
            with patch("httpx.AsyncClient.post", new=AsyncMock(side_effect=http_err)):
                result = await ai_advisor.generate_ai_briefing(SAMPLE_REPORT, SAMPLE_REMEDIATION)

        self.assertEqual(result["source"], "fallback")
        self.assertEqual(result["fallback_reason"], "Gemini HTTP 500")

    async def test_timeout_uses_fallback(self):
        with patch.dict(os.environ, {"GEMINI_API_KEY": "fake-key"}, clear=False):
            with patch("httpx.AsyncClient.post", new=AsyncMock(side_effect=httpx.TimeoutException("Timed out"))):
                result = await ai_advisor.generate_ai_briefing(SAMPLE_REPORT, SAMPLE_REMEDIATION)

        self.assertEqual(result["source"], "fallback")
        self.assertEqual(result["fallback_reason"], "Gemini request timed out")

    async def test_invalid_json_uses_fallback(self):
        mock_resp = MagicMock()
        mock_resp.raise_for_status = MagicMock()
        mock_resp.json.return_value = {
            "candidates": [{"content": {"parts": [{"text": "not valid json"}]}}]
        }

        with patch.dict(os.environ, {"GEMINI_API_KEY": "fake-key"}, clear=False):
            with patch("httpx.AsyncClient.post", new=AsyncMock(return_value=mock_resp)):
                result = await ai_advisor.generate_ai_briefing(SAMPLE_REPORT, SAMPLE_REMEDIATION)

        self.assertEqual(result["source"], "fallback")
        self.assertEqual(result["fallback_reason"], "Invalid or unavailable Gemini response")

    async def test_valid_response_and_cache_hit(self):
        ai_json = '{"headline": "High risk in requests.", "key_risks": ["Leak risk"], "upgrade_guidance": "Upgrade now.", "unpinned_note": "All pinned."}'
        mock_resp = MagicMock()
        mock_resp.raise_for_status = MagicMock()
        mock_resp.json.return_value = {
            "candidates": [{"content": {"parts": [{"text": ai_json}]}}]
        }
        mock_post = AsyncMock(return_value=mock_resp)

        with patch.dict(os.environ, {"GEMINI_API_KEY": "fake-key"}, clear=False):
            with patch("httpx.AsyncClient.post", new=mock_post):
                first = await ai_advisor.generate_ai_briefing(SAMPLE_REPORT, SAMPLE_REMEDIATION)
                second = await ai_advisor.generate_ai_briefing(SAMPLE_REPORT, SAMPLE_REMEDIATION)

        self.assertTrue(first["enabled"])
        self.assertFalse(first["cached"])
        self.assertTrue(second["cached"])
        self.assertEqual(mock_post.await_count, 1)


if __name__ == "__main__":
    unittest.main()