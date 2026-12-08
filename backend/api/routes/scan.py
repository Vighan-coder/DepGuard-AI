import json
from fastapi import APIRouter, UploadFile, File, Form, HTTPException, Query, Request
from fastapi.responses import Response
from pydantic import BaseModel
from backend.core.lockfile_parser import parse_and_resolve_dependencies
from backend.core.vulnerability_scanner import scan_dependencies
from backend.core.remediation_advisor import generate_remediation_plan
from backend.core.ai_advisor import _minimal_local_context_check, generate_ai_briefing
from backend.database import (
    save_scan,
    get_scan_history,
    get_scan_by_id,
    update_scan_ai_briefing,
    get_typosquat_dismissals,
    save_typosquat_dismissal,
)
from backend.reports.report_exporter import generate_cyclonedx_sbom, generate_markdown_report
from backend.utils.rate_limiter import enforce_rate_limit

router = APIRouter()

ALLOWED_LOCKFILES = ("poetry.lock", "uv.lock", "pipfile.lock")


class TyposquatDismissRequest(BaseModel):
    package: str


@router.post("/upload")
async def upload_requirements(
    request: Request,
    file: UploadFile = File(...),
    project_context: str | None = Form(
        None,
        description="What are you building? (e.g., 'Async FastAPI REST API on Python 3.12')",
    ),
    include_ai: bool = Query(True, description="Set false to skip AI briefing and run scanner only"),
):
    fname = (file.filename or "").lower()
    if not (fname.endswith(".txt") or fname.endswith(ALLOWED_LOCKFILES)):
        raise HTTPException(
            status_code=400,
            detail="Unsupported file. Upload requirements.txt, poetry.lock, uv.lock, or Pipfile.lock.",
        )

    content = await file.read()
    try:
        text_content = content.decode("utf-8-sig")
    except UnicodeDecodeError:
        raise HTTPException(status_code=400, detail="File must use UTF-8 encoding")

    try:
        parsed = parse_and_resolve_dependencies(file.filename, text_content)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))

    had_context = bool(project_context and project_context.strip())
    clean_local_ctx, local_status = _minimal_local_context_check(project_context)

    client_ip = request.client.host if request.client else "unknown"
    dismissed = get_typosquat_dismissals(client_ip)
    security_report = await scan_dependencies(
        parsed.get("dependencies", []),
        dismissed_packages=dismissed,
        project_context=clean_local_ctx,
        client_ip=client_ip,
    )
    remediation = generate_remediation_plan(security_report)

    ai_briefing = None
    if include_ai:
        enforce_rate_limit(client_ip)
        ai_briefing = await generate_ai_briefing(
            security_report,
            remediation,
            project_context=project_context,
        )
        context_used = bool(ai_briefing.get("context_used"))
        context_status = ai_briefing.get("context_status", "unusable")
    else:
        context_used = local_status == "ok"
        context_status = local_status

    stored_context = clean_local_ctx if context_used else None
    context_rejected = had_context and not context_used

    scan_id = save_scan(
        filename=file.filename,
        parsed=parsed,
        security_report=security_report,
        remediation=remediation,
        ai_briefing=ai_briefing,
        project_context=stored_context,
    )

    return {
        "scan_id": scan_id,
        "filename": file.filename,
        "project_context": stored_context,
        "context_used": context_used,
        "context_status": context_status,
        "context_rejected": context_rejected,
        "parsed": parsed,
        "security_report": security_report,
        "remediation": remediation,
        "ai_briefing": ai_briefing,
    }


@router.post("/typosquat/dismiss")
def dismiss_typosquat(payload: TyposquatDismissRequest, request: Request):
    pkg = payload.package.strip()
    if not pkg:
        raise HTTPException(status_code=400, detail="Package name is required")
    client_ip = request.client.host if request.client else "local"
    save_typosquat_dismissal(client_ip, pkg)
    return {"dismissed": True, "package": pkg}


@router.post("/{scan_id}/explain")
async def explain_saved_scan(
    scan_id: int,
    request: Request,
    project_context: str | None = Query(None, description="Optional override for what you're building"),
):
    client_ip = request.client.host if request.client else "unknown"
    enforce_rate_limit(client_ip)

    scan = get_scan_by_id(scan_id)
    if not scan:
        raise HTTPException(status_code=404, detail="Scan not found")

    effective_context = project_context if project_context is not None else scan.get("project_context")
    ai_briefing = await generate_ai_briefing(
        scan["security_report"],
        scan["remediation"],
        project_context=effective_context,
    )
    update_scan_ai_briefing(scan_id, ai_briefing)

    return {
        "scan_id": scan_id,
        "context_used": bool(ai_briefing.get("context_used")),
        "ai_briefing": ai_briefing,
    }


@router.get("/history")
def list_scan_history(limit: int = Query(20, ge=1, le=100)):
    return {"scans": get_scan_history(limit=limit)}


@router.get("/{scan_id}/export")
def export_scan_report(
    scan_id: int,
    format: str = Query("sbom", pattern="^(sbom|markdown)$", description="Export as CycloneDX 'sbom' or 'markdown'"),
):
    scan = get_scan_by_id(scan_id)
    if not scan:
        raise HTTPException(status_code=404, detail="Scan not found")

    if format == "markdown":
        md_content = generate_markdown_report(scan)
        return Response(
            content=md_content,
            media_type="text/markdown",
            headers={"Content-Disposition": f'attachment; filename="depguard-scan-{scan_id}.md"'},
        )

    sbom_content = generate_cyclonedx_sbom(scan)
    return Response(
        content=json.dumps(sbom_content, indent=2),
        media_type="application/json",
        headers={"Content-Disposition": f'attachment; filename="depguard-sbom-{scan_id}.json"'},
    )


@router.get("/{scan_id}")
def get_scan_detail(scan_id: int):
    scan = get_scan_by_id(scan_id)
    if not scan:
        raise HTTPException(status_code=404, detail="Scan not found")
    return scan