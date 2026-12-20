"""Files automation flows produce: stored by IntelFeed, listed on the Automation page.

A flow that builds a CSV or report hands the bytes to POST
/api/automation/files; they are written under ``automation_files_dir``
named by row id, never by the sent filename, and downloads are always
attachments. Retention prunes unpinned files after
``automation_file_retention_days``.
"""

import hashlib
import re
import uuid
from datetime import UTC, datetime, timedelta
from pathlib import Path

from fastapi import HTTPException
from sqlalchemy.ext.asyncio import AsyncSession

from app.config import settings
from app.models.automation_file import AutomationFile

MAX_EMAIL_ATTACHMENT_BYTES = 10 * 1024 * 1024

# Extension -> served content type. Only these extensions are accepted; svg
# and script types are not. html is allowed because every download is served
# as an attachment with nosniff (app/api/automation_files.py), so a browser
# saves it and does not render it.
ALLOWED_TYPES: dict[str, str] = {
    "csv": "text/csv",
    "tsv": "text/tab-separated-values",
    "json": "application/json",
    "ndjson": "application/x-ndjson",
    "md": "text/markdown",
    "txt": "text/plain",
    "html": "text/html",
    "pdf": "application/pdf",
    "xlsx": "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
    "zip": "application/zip",
    "stix": "application/json",
}

_FILENAME_SAFE = re.compile(r"[^A-Za-z0-9._ ()-]+")


def files_dir() -> Path:
    return Path(settings.automation_files_dir)


def file_path(file_id: uuid.UUID) -> Path:
    return files_dir() / str(file_id)


def sanitize_filename(name: str) -> str:
    name = _FILENAME_SAFE.sub("_", (name or "file").strip())[:255].strip(". ")
    return name or "file"


def max_file_bytes() -> int:
    return int(settings.get("automation_file_max_mb") or 25) * 1024 * 1024


async def store_file(
    db: AsyncSession,
    *,
    data: bytes,
    filename: str,
    owner_user_id: uuid.UUID | None,
    flow_id: str | None,
    node_id: str | None,
    visibility: str = "owner",
    retention_days: int | None = None,
    pinned: bool = False,
) -> AutomationFile:
    """Validate, write to disk and record one file; emits automation.file_created."""
    filename = sanitize_filename(filename)
    ext = filename.rsplit(".", 1)[-1].lower() if "." in filename else ""
    if ext not in ALLOWED_TYPES:
        raise HTTPException(
            status_code=422,
            detail=f"File type .{ext or '?'} is not allowed; allowed: {', '.join(sorted(ALLOWED_TYPES))}",
        )
    if len(data) > max_file_bytes():
        raise HTTPException(status_code=413, detail=f"File over {max_file_bytes() // (1024 * 1024)} MB")
    if visibility not in ("owner", "all"):
        raise HTTPException(status_code=422, detail="visibility must be owner or all")

    days = retention_days if retention_days is not None else int(settings.get("automation_file_retention_days") or 30)
    row = AutomationFile(
        flow_id=(flow_id or None) and flow_id[:64],
        node_id=(node_id or None) and node_id[:64],
        owner_user_id=owner_user_id,
        filename=filename,
        content_type=ALLOWED_TYPES[ext],
        size=len(data),
        sha256=hashlib.sha256(data).hexdigest(),
        visibility=visibility,
        pinned=pinned,
        expires_at=None if pinned else datetime.now(UTC) + timedelta(days=max(1, days)),
    )
    db.add(row)
    await db.flush()

    directory = files_dir()
    directory.mkdir(parents=True, exist_ok=True)
    file_path(row.id).write_bytes(data)

    from app.services.outbox import emit_event

    await emit_event(
        db,
        "automation.file_created",
        subject_type="automation_file",
        subject_id=str(row.id),
        audience="all" if visibility == "all" else "owner",
        owner_user_id=owner_user_id,
        payload={
            "filename": row.filename,
            "size": row.size,
            "content_type": row.content_type,
            "flow_id": row.flow_id,
            "download": f"/api/automation/files/{row.id}",
        },
    )
    await db.commit()
    await db.refresh(row)

    if flow_id:
        from app.services.automation_activity import record_activity

        await record_activity(
            flow_id=flow_id,
            node_id=node_id,
            owner_user_id=owner_user_id,
            kind="file",
            name=row.filename,
        )
    return row


def remove_from_disk(file_id: uuid.UUID) -> None:
    try:
        file_path(file_id).unlink(missing_ok=True)
    except OSError:
        pass
