import unittest
from unittest.mock import AsyncMock, MagicMock, patch

from backend.core.github_service import (
    parse_github_url,
    patch_requirements_content,
    build_pr_body,
    create_or_update_fix_pr,
)
from backend.database import encrypt_token, decrypt_token


class TestPhase3GitHub(unittest.IsolatedAsyncioTestCase):
    def test_url_validation_blocks_ssrf_and_non_github(self):
        self.assertEqual(parse_github_url("https://github.com/fastapi/fastapi"), ("fastapi", "fastapi"))
        for bad in (
            "http://github.com/a/b",
            "https://evil.com/a/b",
            "https://127.0.0.1/a/b",
            "file:///etc/passwd",
            "https://github.com/onlyone",
        ):
            with self.assertRaises(ValueError):
                parse_github_url(bad)

    def test_patch_preserves_comments_and_order(self):
        original = "# Web deps\nfastapi==0.109.0\nrequests==2.28.1  # http\npydantic==2.5.3\n"
        patched = patch_requirements_content(original, {"requests": "2.33.0", "fastapi": "0.109.1"})
        self.assertIn("# Web deps", patched)
        self.assertIn("fastapi==0.109.1", patched)
        self.assertIn("requests==2.33.0  # http", patched)
        self.assertIn("pydantic==2.5.3", patched)

    def test_pr_body_includes_table_and_notes(self):
        body = build_pr_body(
            "owner/repo",
            {"requests": ("2.28.1", "2.33.0")},
            {"risk_score": 65, "overall_risk": "HIGH", "kev_count": 1},
            {"headline": "Upgrade requests immediately.", "key_risks": ["Leak risk"]},
            ["poetry.lock was not regenerated automatically."],
        )
        self.assertIn("| `requests` | `2.28.1` | `2.33.0` |", body)
        self.assertIn("Upgrade requests immediately.", body)
        self.assertIn("poetry.lock", body)

    async def test_pr_creation_is_idempotent(self):
        mock_client = AsyncMock()
        mock_client.__aenter__.return_value = mock_client
        mock_client.get.side_effect = [
            MagicMock(status_code=200),  # branch exists
            MagicMock(status_code=200, json=lambda: {"sha": "abc"}),  # file sha
            MagicMock(status_code=200, json=lambda: [{"number": 7, "html_url": "https://github.com/o/r/pull/7"}]),
        ]
        mock_client.put.return_value = MagicMock(status_code=200)
        mock_client.patch.return_value = MagicMock(status_code=200)

        with patch("httpx.AsyncClient", return_value=mock_client):
            res = await create_or_update_fix_pr(
                "o", "r", "tok", "main",
                [{"path": "requirements.txt", "content": "requests==2.33.0\n", "sha": "abc"}],
                "title", "body",
            )
        self.assertTrue(res["updated"])
        self.assertEqual(res["pr_url"], "https://github.com/o/r/pull/7")
        mock_client.post.assert_not_awaited()

    def test_token_encrypted_at_rest(self):
        raw = "ghp_super_secret_token_123"
        enc = encrypt_token(raw)
        self.assertNotIn(raw, enc)
        self.assertEqual(decrypt_token(enc), raw)


if __name__ == "__main__":
    unittest.main()