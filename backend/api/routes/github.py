import httpx
from fastapi import APIRouter, HTTPException, Request
from pydantic import BaseModel
from backend.core.github_service import (
    parse_github_url,
    fetch_repo_dependency_files,
    infer_project_context,
    patch_requirements_content,
    build_pr_body,
    create_or_update_fix_pr,
)
from backend.core.lockfile_parser import parse_and_resolve_dependencies
from backend.core.vulnerability_scanner import scan_dependencies
from backend.core.remediation_advisor import generate_remediation_plan
from backend.core.ai_advisor import generate_ai_briefing
from backend.database import (
    save_scan,
    get_scan_by_id,
    save_github_token,
    get_github_connection,
    delete_github_connection,
    update_scan_pr_url,
    get_typosquat_dismissals,
)
from backend.utils.rate_limiter import enforce_rate_limit

router = APIRouter()


class GitHubConnectRequest(BaseModel):
    token: str


class GitHubScanRequest(BaseModel):
    repo_url: str
    project_context: str | None = None
    include_ai: bool = True
    selected_paths: list[str] | None = None


class GitHubPRRequest(BaseModel):
    scan_id: int
    use_minimal_safe: bool = False


def _client_key(request: Request) -> str:
    return request.client.host if request.client else "local"


@router.post("/connect")
async def connect_github(payload: GitHubConnectRequest, request: Request):
    token = payload.token.strip()
    if not token:
        raise HTTPException(status_code=400, detail="Token is required")
    async with httpx.AsyncClient(timeout=10.0) as client:
        resp = await client.get(
            "https://api.github.com/user",
            headers={"Authorization": f"Bearer {token}", "Accept": "application/vnd.github+json"},
        )
    if resp.status_code != 200:
        raise HTTPException(status_code=401, detail="Invalid GitHub token")
    username = resp.json().get("login")
    save_github_token(_client_key(request), token, username)
    return {"connected": True, "username": username}


@router.get("/status")
def github_status(request: Request):
    conn = get_github_connection(_client_key(request))
    if not conn:
        return {"connected": False, "username": None}
    return {"connected": True, "username": conn["username"]}


@router.delete("/disconnect")
def disconnect_github(request: Request):
    delete_github_connection(_client_key(request))
    return {"connected": False}


@router.post("/scan")
async def scan_github_repo(payload: GitHubScanRequest, request: Request):
    client_key = _client_key(request)
    enforce_rate_limit(f"gh:{client_key}", max_requests=5, window_seconds=60)

    try:
        owner, repo = parse_github_url(payload.repo_url)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))

    conn = get_github_connection(client_key)
    token = conn["token"] if conn else None

    try:
        repo_data = await fetch_repo_dependency_files(
            owner, repo, token=token, selected_paths=payload.selected_paths
        )
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc))
    except RuntimeError as exc:
        raise HTTPException(status_code=429, detail=str(exc))

    if not repo_data["files"]:
        raise HTTPException(
            status_code=404,
            detail="No supported Python dependency files found in this repository.",
        )

    all_deps = []
    file_snapshots = []
    for f in repo_data["files"]:
        try:
            parsed_f = parse_and_resolve_dependencies(f["path"], f["content"])
        except ValueError:
            continue
        for d in parsed_f.get("dependencies", []):
            d["source_file"] = f["path"]
            all_deps.append(d)
        file_snapshots.append({"path": f["path"], "sha": f["sha"], "content": f["content"]})

    effective_context = (payload.project_context or "").strip() or infer_project_context(
        repo_data["readme_text"], [d["name"] for d in all_deps]
    )

    dismissed = get_typosquat_dismissals(client_key)
    security_report = await scan_dependencies(
        all_deps,
        dismissed_packages=dismissed,
        project_context=effective_context,
        client_ip=client_key,
    )
    remediation = generate_remediation_plan(security_report)
    ai_briefing = (
        await generate_ai_briefing(security_report, remediation, project_context=effective_context)
        if payload.include_ai
        else None
    )

    repo_full = f"{owner}/{repo}"
    parsed_bundle = {
        "file_type": "github-repo",
        "detected_paths": repo_data["detected_paths"],
        "repo_files": file_snapshots,
        "total_dependencies": len(all_deps),
        "dependencies": all_deps,
    }

    scan_id = save_scan(
        filename=repo_full,
        parsed=parsed_bundle,
        security_report=security_report,
        remediation=remediation,
        ai_briefing=ai_briefing,
        project_context=effective_context,
        repo_url=f"https://github.com/{repo_full}",
        repo_branch=repo_data["default_branch"],
    )

    return {
        "scan_id": scan_id,
        "filename": repo_full,
        "repo_url": f"https://github.com/{repo_full}",
        "repo_branch": repo_data["default_branch"],
        "project_context": effective_context,
        "parsed": parsed_bundle,
        "security_report": security_report,
        "remediation": remediation,
        "ai_briefing": ai_briefing,
    }


@router.post("/pr")
async def open_fix_pr(payload: GitHubPRRequest, request: Request):
    client_key = _client_key(request)
    conn = get_github_connection(client_key)
    if not conn:
        raise HTTPException(status_code=401, detail="Connect a GitHub token in Settings before opening a PR.")

    scan = get_scan_by_id(payload.scan_id)
    if not scan or not scan.get("repo_url"):
        raise HTTPException(status_code=404, detail="GitHub repo scan not found.")

    owner, repo = parse_github_url(scan["repo_url"])
    security_report = scan.get("security_report", {})
    supply_chain = security_report.get("supply_chain", {})
    malicious_names = {m["package"].lower() for m in supply_chain.get("malicious", []) if m.get("package")}

    recs = scan.get("remediation", {}).get("recommendations", [])
    upgrades: dict[str, str] = {}
    upgrade_pairs: dict[str, tuple[str, str]] = {}
    for r in recs:
        if r.get("malicious") or r["package"].lower() in malicious_names:
            continue
        target_ver = (
            (r.get("minimal_safe_version") or r.get("recommended_version"))
            if payload.use_minimal_safe
            else r.get("recommended_version")
        )
        if target_ver:
            upgrades[r["package"]] = target_ver
            upgrade_pairs[r["package"]] = (r["current_version"], target_ver)

    if not upgrades:
        raise HTTPException(status_code=400, detail="No auto-fixable package upgrades available.")

    file_updates = []
    lockfile_notes = []
    for f in scan.get("parsed", {}).get("repo_files", []):
        if f["path"].lower().endswith(".txt"):
            patched = patch_requirements_content(f["content"], upgrades, malicious_packages=malicious_names)
            if patched != f["content"]:
                file_updates.append({"path": f["path"], "content": patched, "sha": f["sha"]})
        elif f["path"].lower().endswith(".lock"):
            lockfile_notes.append(f"`{f['path']}` was not regenerated automatically—re-lock locally after merging.")

    if not file_updates:
        raise HTTPException(status_code=400, detail="No pinned requirements*.txt lines could be patched automatically.")

    pr_body = build_pr_body(
        f"{owner}/{repo}",
        upgrade_pairs,
        security_report.get("summary", {}),
        scan.get("ai_briefing"),
        lockfile_notes,
        supply_chain=supply_chain,
    )
    pr_title = f"fix(security): patch {len(upgrades)} vulnerable Python dependencies"

    try:
        pr_res = await create_or_update_fix_pr(
            owner=owner,
            repo=repo,
            token=conn["token"],
            default_branch=scan.get("repo_branch", "main"),
            file_updates=file_updates,
            pr_title=pr_title,
            pr_body=pr_body,
        )
    except RuntimeError as exc:
        raise HTTPException(status_code=429, detail=str(exc))

    update_scan_pr_url(payload.scan_id, pr_res["pr_url"], pr_res["branch"])
    return pr_res