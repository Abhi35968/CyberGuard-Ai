import logging
from asyncio import timeout
from collections.abc import AsyncIterator
from pathlib import PureWindowsPath
from typing import Annotated, Literal
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from sqlalchemy import func, select
from sqlalchemy.orm import Session, aliased
from starlette.concurrency import run_in_threadpool
from starlette.datastructures import UploadFile
from starlette.formparsers import MultiPartException, MultiPartParser
from starlette.requests import ClientDisconnect

from app.core.config import get_settings
from app.db.session import get_session
from app.models.inventory import Application, Component, DependencyEdge, Scan
from app.schemas.inventory import (
    ApplicationCreate, ApplicationRead, ComponentRead, DependencyRead, InventoryPage,
    InventorySummary, ScanRead, ScanUploadResponse,
)
from app.services.dependency_graph import SbomValidationError
from app.services.inventory import store_inventory
from app.services.package_identity import component_identity
from app.services.sbom import parse_sbom

router = APIRouter(prefix="/api/v1")
logger = logging.getLogger("uvicorn.error").getChild("inventory")
DbSession = Annotated[Session, Depends(get_session)]
Offset = Annotated[int, Query(ge=0)]
Limit = Annotated[int, Query(ge=1, le=200)]
EcosystemFilter = Literal["npm", "pypi"]
MULTIPART_OVERHEAD = 64 * 1024
UPLOAD_TIMEOUT_SECONDS = 20


class UploadTooLarge(MultiPartException):
    pass


def application_or_404(db: Session, application_id: UUID) -> Application:
    application = db.get(Application, application_id)
    if application is None:
        raise HTTPException(404, "Application not found.")
    return application


def scan_or_404(db: Session, scan_id: UUID) -> Scan:
    scan = db.get(Scan, scan_id)
    if scan is None:
        raise HTTPException(404, "Scan not found.")
    return scan


async def bounded_body(request: Request, maximum: int) -> AsyncIterator[bytes]:
    size = 0
    async for chunk in request.stream():
        size += len(chunk)
        if size > maximum:
            raise UploadTooLarge("Upload exceeds the maximum size.")
        yield chunk


async def read_sbom_upload(request: Request) -> tuple[str, bytes]:
    content_type = request.headers.get("content-type", "").partition(";")[0].strip().lower()
    if content_type != "multipart/form-data":
        raise HTTPException(415, "Send a multipart form with an SBOM in the file field.")

    limit = get_settings().sbom_max_upload_bytes
    limit_message = f"SBOM files may be at most {limit:,} bytes."
    length = request.headers.get("content-length")
    if length is not None:
        if not length.isascii() or not length.isdecimal() or len(length) > 16:
            raise HTTPException(400, "Invalid upload content length.")
        if int(length) > limit + MULTIPART_OVERHEAD:
            raise HTTPException(413, limit_message)
    parser = MultiPartParser(
        request.headers,
        bounded_body(request, limit + MULTIPART_OVERHEAD),
        max_files=1,
        max_fields=0,
    )
    try:
        async with timeout(UPLOAD_TIMEOUT_SECONDS):
            form = await parser.parse()
    except UploadTooLarge as exc:
        raise HTTPException(413, limit_message) from exc
    except ClientDisconnect as exc:
        raise HTTPException(400, "The upload ended before it was received.") from exc
    except TimeoutError as exc:
        raise HTTPException(408, "The SBOM upload timed out.") from exc
    except (MultiPartException, ValueError) as exc:
        raise HTTPException(400, "Malformed multipart form. Supply one file field.") from exc

    try:
        upload = form.get("file")
        if not isinstance(upload, UploadFile):
            raise HTTPException(422, "The file field must contain an SBOM upload.")
        if upload.size is not None and upload.size > limit:
            raise HTTPException(413, limit_message)
        content = await upload.read(limit + 1)
        if len(content) > limit:
            raise HTTPException(413, limit_message)
        if not content:
            raise HTTPException(422, "The uploaded SBOM file is empty.")
        filename = PureWindowsPath(upload.filename or "sbom.json").name
        filename = "".join(char for char in filename if char.isprintable())
        return filename[:255] if filename not in {"", ".", ".."} else "sbom.json", content
    finally:
        await form.close()


@router.post("/applications", response_model=ApplicationRead, status_code=201)
def create_application(payload: ApplicationCreate, db: DbSession) -> Application:
    application = Application(**payload.model_dump())
    db.add(application)
    db.commit()
    return application


@router.get("/applications", response_model=list[ApplicationRead])
def list_applications(db: DbSession) -> list[Application]:
    statement = select(Application).order_by(Application.name, Application.id)
    return list(db.scalars(statement))


@router.get("/applications/{application_id}", response_model=ApplicationRead)
def get_application(application_id: UUID, db: DbSession) -> Application:
    return application_or_404(db, application_id)


@router.get("/applications/{application_id}/scans", response_model=InventoryPage[ScanRead])
def list_application_scans(
    application_id: UUID, db: DbSession, offset: Offset = 0, limit: Limit = 50,
) -> InventoryPage[ScanRead]:
    application_or_404(db, application_id)
    scope = Scan.application_id == application_id
    total = db.scalar(select(func.count()).select_from(Scan).where(scope))
    query = select(Scan).where(scope).order_by(Scan.created_at.desc(), Scan.id).offset(offset).limit(limit)
    return InventoryPage[ScanRead](
        items=[ScanRead.model_validate(scan) for scan in db.scalars(query)],
        total=total or 0, offset=offset, limit=limit,
    )

@router.post(
    "/scans/upload/{application_id}",
    response_model=ScanUploadResponse,
    status_code=201,
    openapi_extra={
        "requestBody": {
            "required": True,
            "content": {
                "multipart/form-data": {
                    "schema": {
                        "type": "object",
                        "properties": {"file": {"type": "string", "format": "binary"}},
                        "required": ["file"],
                    }
                }
            },
        }
    },
)
async def upload_sbom(application_id: UUID, request: Request, db: DbSession) -> ScanUploadResponse:
    await run_in_threadpool(application_or_404, db, application_id)
    # Close the read transaction before receiving and validating the upload.
    await run_in_threadpool(db.rollback)
    filename, content = await read_sbom_upload(request)
    try:
        sbom = await run_in_threadpool(parse_sbom, content)
    except SbomValidationError as exc:
        logger.info("sbom_import_rejected application_id=%s reason=invalid_sbom", application_id)
        raise HTTPException(422, str(exc)) from exc

    scan = await run_in_threadpool(store_inventory, db, application_id, filename, sbom)
    logger.info(
        "sbom_import_completed scan_id=%s application_id=%s components=%d edges=%d",
        scan.id, application_id, scan.total_components, scan.total_dependency_edges,
    )
    return ScanUploadResponse(scan_id=scan.id, status=scan.status, summary=sbom.summary)


@router.get("/scans/{scan_id}", response_model=ScanRead)
def get_scan(scan_id: UUID, db: DbSession) -> Scan:
    return scan_or_404(db, scan_id)


@router.get("/scans/{scan_id}/components", response_model=InventoryPage[ComponentRead])
def get_components(
    scan_id: UUID, db: DbSession, offset: Offset = 0, limit: Limit = 50,
    ecosystem: EcosystemFilter | None = None,
) -> InventoryPage[ComponentRead]:
    scan = scan_or_404(db, scan_id)
    scope = [Component.scan_id == scan_id, Component.is_root.is_(False)]
    total = scan.total_components
    if ecosystem is not None:
        scope.append(Component.ecosystem == ecosystem)
        total = db.scalar(select(func.count()).select_from(Component).where(*scope)) or 0
    statement = (
        select(Component)
        .where(*scope)
        .order_by(Component.id)
        .offset(offset)
        .limit(limit)
    )
    items = []
    for component in db.scalars(statement):
        _, outcome = component_identity(component)
        item = ComponentRead.model_validate(component)
        item.identity_status = outcome or "eligible"
        items.append(item)
    return InventoryPage[ComponentRead](
        items=items,
        total=total,
        offset=offset,
        limit=limit,
    )


@router.get("/scans/{scan_id}/dependencies", response_model=InventoryPage[DependencyRead])
def get_dependencies(
    scan_id: UUID, db: DbSession, offset: Offset = 0, limit: Limit = 50
) -> InventoryPage[DependencyRead]:
    scan = scan_or_404(db, scan_id)
    source, target = aliased(Component), aliased(Component)
    statement = (
        select(DependencyEdge, source.bom_ref, target.bom_ref)
        .join(source, DependencyEdge.source_component_id == source.id)
        .join(target, DependencyEdge.target_component_id == target.id)
        .where(DependencyEdge.scan_id == scan_id)
        .order_by(DependencyEdge.id)
        .offset(offset)
        .limit(limit)
    )
    return InventoryPage[DependencyRead](
        items=[
            DependencyRead(
                id=edge.id,
                scan_id=edge.scan_id,
                source_component_id=edge.source_component_id,
                target_component_id=edge.target_component_id,
                source_bom_ref=source_ref,
                target_bom_ref=target_ref,
            )
            for edge, source_ref, target_ref in db.execute(statement)
        ],
        total=scan.total_dependency_edges,
        offset=offset,
        limit=limit,
    )


@router.get("/scans/{scan_id}/summary", response_model=InventorySummary)
def get_summary(scan_id: UUID, db: DbSession) -> InventorySummary:
    return InventorySummary.model_validate(scan_or_404(db, scan_id).summary_json)
