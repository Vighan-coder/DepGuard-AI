import base64
import hashlib
import re
from urllib.parse import urlparse
import httpx

GITHUB_API = "https://api.github.com"
MAX_DEP_FILES = 15
MAX_FILE_BYTES = 1024 * 1024
_OWNER_REPO_RE = re.compile(r"^[A-Za-z0-9_.-]+$")
_DEP_FILE_RE = re.compile(
    r"(^|/)(requirements[^/]*\.txt|pyproject\.toml|poetry\.lock|uv\.lock|Pipfile\.lock)$",
    re.IGNORECASE,
)


def parse_github_url(raw_url: str) -> tuple[str, str]:
    url = raw_url.strip()
    if not url.startswith("https://"):
        raise ValueError("Only https://github.com/<owner>/<repo> URLs are allowed.")
    parsed = urlparse(url)
    if parsed.netloc.lower() != "github.com":
        raise ValueError("Only github.com repository URLs are supported.")

    parts = [p for p in parsed.path.strip("/").split("/") if p]
    if len(parts) < 2:
        raise ValueError("Provide a full repository URL like https://github.com/owner/repo.")
    owner, repo = parts[0], parts[1].removesuffix(".git")
    if not _OWNER_REPO_RE.match(owner) or not _OWNER_REPO_RE.match(repo):
        raise ValueError("Invalid GitHub owner or repository name.")
    return owner, repo


def _gh_headers(token: str | None = None) -> dict[str, str]:
    headers = {
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
    }
    if token:
        headers["Authorization"] = f"Bearer {token}"
    return headers


def _check_rate_limit(resp: httpx.Response) -> None:
    if resp.status_code in (403, 429) and "rate limit" in resp.text.lower():
        raise RuntimeError("GitHub API rate limit reached. Connect a GitHub token in Settings or try again shortly.")
    if resp.status_code == 404:
        raise ValueError("Repository or file not found (or private without a connected GitHub token).")
    resp.raise_for_status()


def infer_project_context(readme_text: str, dep_names: list[str]) -> str:
    lower_deps = {d.lower() for d in dep_names}
    hints = []
    if "fastapi" in lower_deps:
        hints.append("FastAPI web API")
    elif "django" in lower_deps:
        hints.append("Django web application")
    elif "flask" in lower_deps:
        hints.append("Flask web service")
    if lower_deps & {"torch", "tensorflow", "scikit-learn", "numpy", "pandas"}:
        hints.append("ML / data pipeline")

    first_line = ""
    for line in readme_text.splitlines():
        clean = line.strip().lstrip("# ").strip()
        if len(clean) > 15:
            first_line = clean[:140]
            break

    base = ", ".join(hints) if hints else "Python project"
    return f"{base} — {first_line}" if first_line else base


async def fetch_repo_dependency_files(
    owner: str,
    repo: str,
    token: str | None = None,
    selected_paths: list[str] | None = None,
) -> dict:
    headers = _gh_headers(token)
    async with httpx.AsyncClient(timeout=20.0) as client:
        repo_resp = await client.get(f"{GITHUB_API}/repos/{owner}/{repo}", headers=headers)
        _check_rate_limit(repo_resp)
        repo_info = repo_resp.json()
        default_branch = repo_info.get("default_branch", "main")

        tree_resp = await client.get(
            f"{GITHUB_API}/repos/{owner}/{repo}/git/trees/{default_branch}",
            params={"recursive": "1"},
            headers=headers,
        )
        _check_rate_limit(tree_resp)
        tree_items = tree_resp.json().get("tree", [])

        candidates = [
            item
            for item in tree_items
            if item.get("type") == "blob"
            and (item.get("size") or 0) <= MAX_FILE_BYTES
            and _DEP_FILE_RE.search(item.get("path", ""))
        ][:MAX_DEP_FILES]

        if selected_paths:
            selected_set = set(selected_paths)
            candidates = [c for c in candidates if c["path"] in selected_set]

        readme_item = next(
            (i for i in tree_items if i.get("type") == "blob" and i.get("path", "").lower() in ("readme.md", "readme.txt")),
            None,
        )

        files = []
        for item in candidates:
            f_resp = await client.get(
                f"{GITHUB_API}/repos/{owner}/{repo}/contents/{item['path']}",
                params={"ref": default_branch},
                headers=headers,
            )
            _check_rate_limit(f_resp)
            raw_b64 = f_resp.json().get("content", "")
            text = base64.b64decode(raw_b64).decode("utf-8", errors="replace")
            files.append({"path": item["path"], "sha": f_resp.json().get("sha"), "content": text})

        readme_text = ""
        if readme_item:
            r_resp = await client.get(
                f"{GITHUB_API}/repos/{owner}/{repo}/contents/{readme_item['path']}",
                params={"ref": default_branch},
                headers=headers,
            )
            if r_resp.status_code == 200:
                readme_text = base64.b64decode(r_resp.json().get("content", "")).decode("utf-8", errors="replace")

    return {
        "owner": owner,
        "repo": repo,
        "default_branch": default_branch,
        "detected_paths": [c["path"] for c in candidates],
        "files": files,
        "readme_text": readme_text,
    }


def patch_requirements_content(
    original: str,
    upgrades: dict[str, str],
    malicious_packages: set[str] | list[str] | None = None,
) -> str:
    """Update pinned == versions in place while preserving comments, order, and formatting.
    Never auto-patches packages flagged as malicious.
    """
    if not upgrades:
        return original
    mal_set = {m.lower() for m in (malicious_packages or ())}
    norm_upgrades = {k.lower(): v for k, v in upgrades.items() if k.lower() not in mal_set}
    if not norm_upgrades:
        return original

    out_lines = []
    for line in original.splitlines(keepends=True):
        stripped = line.lstrip()
        if not stripped or stripped.startswith("#"):
            out_lines.append(line)
            continue
        match = re.match(r"^([A-Za-z0-9_.-]+)(\s*==\s*)([^\s;#]+)(.*)$", line, flags=re.DOTALL)
        if match and match.group(1).lower() in norm_upgrades:
            pkg, eq, _old_ver, tail = match.groups()
            out_lines.append(f"{pkg}{eq}{norm_upgrades[pkg.lower()]}{tail}")
        else:
            out_lines.append(line)
    return "".join(out_lines)


def build_pr_body(
    repo_full: str,
    upgrades: dict[str, tuple[str, str]],
    summary: dict,
    ai_briefing: dict | None,
    lockfile_notes: list[str],
    supply_chain: dict | None = None,
) -> str:
    lines = [
        f"## DepGuard AI Security Fix — `{repo_full}`",
        "",
        f"- **Risk Score:** {summary.get('risk_score', 'N/A')}/100 ({summary.get('overall_risk', 'UNKNOWN')})",
        f"- **Actively Exploited (CISA KEV):** {summary.get('kev_count', 0)}",
        "",
        "### Updated Packages",
        "| Package | Old Version | New Version |",
        "| --- | --- | --- |",
    ]
    for pkg, (old_v, new_v) in upgrades.items():
        lines.append(f"| `{pkg}` | `{old_v}` | `{new_v}` |")
    lines.append("")

    sc = supply_chain or {}
    malicious = sc.get("malicious") or []
    if malicious:
        lines.extend(["### Malicious packages", ""])
        for m in malicious:
            lines.append(
                f"- **`{m.get('package')}`** (`{m.get('advisory_id')}`): **Not auto-patched.** "
                f"{m.get('recommendation', 'Remove this package immediately and rotate any exposed credentials.')}"
            )
        lines.append("")

    breaking = sc.get("breaking_changes") or []
    if breaking:
        lines.extend(["### Review before upgrading", ""])
        for b in breaking:
            risk = b.get("upgrade_risk") or {}
            reasons = "; ".join(risk.get("reasons") or [])
            alt = b.get("alternative")
            alt_text = f" Smallest safe alternative: `{alt['version']}`." if alt and alt.get("version") else ""
            lines.append(
                f"- **`{b.get('package')}`** (`{b.get('installed_version')}` -> `{b.get('latest_fixed_version')}`, "
                f"risk: `{risk.get('level', 'review')}`): {reasons}.{alt_text}"
            )
        lines.append("")

    if ai_briefing and ai_briefing.get("headline"):
        lines.extend(["### AI Security Briefing", ai_briefing["headline"], ""])
        for r in ai_briefing.get("key_risks", [])[:4]:
            lines.append(f"- {r}")
        lines.append("")

    if lockfile_notes:
        lines.extend(["### Notes", *[f"- {n}" for n in lockfile_notes], ""])

    return "\n".join(lines)


async def create_or_update_fix_pr(
    owner: str,
    repo: str,
    token: str,
    default_branch: str,
    file_updates: list[dict],
    pr_title: str,
    pr_body: str,
) -> dict:
    headers = _gh_headers(token)
    short_id = hashlib.sha256(f"{owner}/{repo}".encode()).hexdigest()[:8]
    branch_name = f"depguard/fix-{short_id}"

    async with httpx.AsyncClient(timeout=20.0) as client:
        ref_resp = await client.get(f"{GITHUB_API}/repos/{owner}/{repo}/git/ref/heads/{branch_name}", headers=headers)
        if ref_resp.status_code == 404:
            base_ref = await client.get(f"{GITHUB_API}/repos/{owner}/{repo}/git/ref/heads/{default_branch}", headers=headers)
            _check_rate_limit(base_ref)
            base_sha = base_ref.json()["object"]["sha"]
            create_ref = await client.post(
                f"{GITHUB_API}/repos/{owner}/{repo}/git/refs",
                headers=headers,
                json={"ref": f"refs/heads/{branch_name}", "sha": base_sha},
            )
            _check_rate_limit(create_ref)

        for upd in file_updates:
            cur = await client.get(
                f"{GITHUB_API}/repos/{owner}/{repo}/contents/{upd['path']}",
                params={"ref": branch_name},
                headers=headers,
            )
            sha = cur.json().get("sha") if cur.status_code == 200 else upd.get("sha")
            put_resp = await client.put(
                f"{GITHUB_API}/repos/{owner}/{repo}/contents/{upd['path']}",
                headers=headers,
                json={
                    "message": f"chore(security): patch dependencies in {upd['path']}",
                    "content": base64.b64encode(upd["content"].encode("utf-8")).decode("ascii"),
                    "branch": branch_name,
                    "sha": sha,
                },
            )
            _check_rate_limit(put_resp)

        existing_prs = await client.get(
            f"{GITHUB_API}/repos/{owner}/{repo}/pulls",
            params={"state": "open", "head": f"{owner}:{branch_name}"},
            headers=headers,
        )
        _check_rate_limit(existing_prs)
        open_list = existing_prs.json()
        if open_list:
            pr = open_list[0]
            await client.patch(
                f"{GITHUB_API}/repos/{owner}/{repo}/pulls/{pr['number']}",
                headers=headers,
                json={"title": pr_title, "body": pr_body},
            )
            return {"pr_url": pr["html_url"], "branch": branch_name, "updated": True}

        create_pr = await client.post(
            f"{GITHUB_API}/repos/{owner}/{repo}/pulls",
            headers=headers,
            json={"title": pr_title, "head": branch_name, "base": default_branch, "body": pr_body},
        )
        _check_rate_limit(create_pr)
        pr_data = create_pr.json()
        return {"pr_url": pr_data["html_url"], "branch": branch_name, "updated": False}