"""Public downloads of automation files, by link token. No sign-in.

This router takes no JWT and offers nothing but the one file a token names.
Every failure is the same 404. Responses are always attachments with a
sandboxing CSP and ``no-store``, so an HTML file can't run on IntelFeed's
origin and no proxy or CDN keeps a copy that would outlive a revoke.
"""

import structlog
from fastapi import APIRouter, Depends, Path, Request
from fastapi.responses import FileResponse, Response
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.exceptions import AppError
from app.core.rate_limit import client_ip
from app.database import get_db
from app.services.automation_file_links import count_download, resolve_public
from app.services.automation_files import file_path, sanitize_filename

router = APIRouter()
log = structlog.get_logger(__name__)


class _WholeFile(FileResponse):
    """A file response that always sends the whole file.

    A download manager splits one download into several Range requests;
    each would count against the link's download cap. Files here are small
    (the automation file cap), so a Range header is ignored and one request
    is one download.
    """

    async def __call__(self, scope, receive, send) -> None:
        kept = [(k, v) for k, v in scope["headers"] if k.lower() not in (b"range", b"if-range")]
        await super().__call__({**scope, "headers": kept}, receive, send)


_HEADERS = {
    "X-Content-Type-Options": "nosniff",
    "Content-Security-Policy": "default-src 'none'; sandbox",
    "Cache-Control": "no-store",
    "Referrer-Policy": "no-referrer",
    "X-Robots-Tag": "noindex, nofollow",
}


@router.api_route("/{token}", methods=["GET", "HEAD"])
async def download_public_file(
    request: Request,
    token: str = Path(..., description="Public link token"),
    db: AsyncSession = Depends(get_db),
):
    """Download the file a public link names, always as an attachment."""
    ip = client_ip(request)
    link, file = await resolve_public(db, token, ip)
    path = file_path(file.id)
    if not path.is_file():
        raise AppError(code="not_found", message="File not found", status_code=404)

    etag = f'"{file.sha256}"'
    headers = {**_HEADERS, "ETag": etag}
    if request.headers.get("if-none-match") == etag:
        return Response(status_code=304, headers=headers)
    if request.method == "HEAD":
        headers["Content-Length"] = str(file.size)
        headers["Content-Type"] = file.content_type
        return Response(status_code=200, headers=headers)

    if not await count_download(db, link, ip):
        raise AppError(code="not_found", message="File not found", status_code=404)
    log.info("automation_public_file_download", link_id=str(link.id), file_id=str(file.id), client_ip=ip)
    if file.flow_id:
        from app.services.automation_activity import record_activity

        await record_activity(
            flow_id=file.flow_id,
            node_id=file.node_id,
            owner_user_id=file.owner_user_id,
            kind="file",
            name=f"Public download: {file.filename}",
        )
    return _WholeFile(
        path,
        media_type=file.content_type,
        filename=sanitize_filename(file.filename),
        content_disposition_type="attachment",
        headers={**headers, "Accept-Ranges": "none"},
    )
