"""Public links to automation files.

A link is a random token that lets anyone holding it download one file, or
the newest file of a slot (flow + node), without signing in. The public
route answers every failure (unknown, revoked, expired, over its download
cap, outside its IP ranges, feature off) with the same 404, so a guesser
learns nothing about which tokens exist.
"""

import ipaddress
import uuid
from datetime import UTC, datetime, timedelta

from sqlalchemy import or_, select, update
from sqlalchemy.ext.asyncio import AsyncSession

from app.config import settings
from app.core.exceptions import AppError
from app.models.automation_file import AutomationFile, AutomationFileLink
from app.models.outbox_event import in_flow_call
from app.models.user import User

PUBLIC_PATH = "/api/public/files/"
DEFAULT_LINK_DAYS = 7
MAX_CIDRS = 20


def links_enabled() -> bool:
    return bool(settings.get("automation_public_links_enabled"))


def max_link_days() -> int:
    value = settings.get("automation_public_link_max_days")
    return 30 if value is None else max(0, int(value))


def public_url(token: str) -> str:
    return f"{PUBLIC_PATH}{token}"


def may_create_links(user: User) -> bool:
    if user.role == "admin":
        return True
    return str(settings.get("automation_public_links_who") or "admins") == "all_users"


def _not_found() -> AppError:
    return AppError(code="not_found", message="File not found", status_code=404)


def normalize_cidrs(cidrs: list[str] | None) -> list[str] | None:
    """Validate and canonicalise the IP ranges a link is limited to."""
    if not cidrs:
        return None
    if len(cidrs) > MAX_CIDRS:
        raise AppError(code="validation_error", message=f"At most {MAX_CIDRS} IP ranges", status_code=400)
    out: list[str] = []
    for raw in cidrs:
        try:
            out.append(str(ipaddress.ip_network(str(raw).strip(), strict=False)))
        except ValueError:
            raise AppError(code="validation_error", message=f"Not an IP range: {raw}", status_code=400) from None
    return out


def link_expiry(expires_in_days: int | None, file: AutomationFile | None) -> datetime | None:
    """The expiry a new link gets: the requested days, capped by the setting and by its file.

    ``expires_in_days`` 0 asks for no expiry, allowed only when the maximum is 0.
    A link to one file never outlives that file unless the file is pinned.
    """
    cap = max_link_days()
    days = DEFAULT_LINK_DAYS if expires_in_days is None else expires_in_days
    if days < 0:
        raise AppError(code="validation_error", message="expires_in_days can't be negative", status_code=400)
    if days == 0 and cap != 0:
        raise AppError(
            code="validation_error",
            message=f"Links must expire; the maximum is {cap} days",
            status_code=400,
        )
    if cap and days > cap:
        days = cap
    expires = None if days == 0 else datetime.now(UTC) + timedelta(days=days)
    if file is not None and not file.pinned and file.expires_at is not None:
        expires = file.expires_at if expires is None else min(expires, file.expires_at)
    return expires


async def create_link(
    db: AsyncSession,
    *,
    user: User,
    file: AutomationFile | None = None,
    flow_id: str | None = None,
    node_id: str | None = None,
    expires_in_days: int | None = None,
    max_downloads: int | None = None,
    allowed_cidrs: list[str] | None = None,
) -> AutomationFileLink:
    """Create one public link. The caller has already checked the user may manage the target."""
    if not links_enabled():
        raise AppError(
            code="forbidden",
            message=(
                "Public file links are turned off. "
                "An admin can turn them on under Settings > Users > Public File Links."
            ),
            status_code=403,
        )
    if not (in_flow_call() or may_create_links(user)):
        raise AppError(code="forbidden", message="Only admins may create public file links", status_code=403)
    if file is None and not (flow_id and node_id):
        raise AppError(code="validation_error", message="A link needs a file or a flow and node", status_code=400)
    if max_downloads is not None and max_downloads < 1:
        raise AppError(code="validation_error", message="max_downloads must be at least 1", status_code=400)

    link = AutomationFileLink(
        file_id=file.id if file is not None else None,
        flow_id=None if file is not None else flow_id[:64],
        node_id=None if file is not None else node_id[:64],
        created_by=user.id,
        expires_at=link_expiry(expires_in_days, file),
        max_downloads=max_downloads,
        allowed_cidrs=normalize_cidrs(allowed_cidrs),
    )
    db.add(link)
    await db.flush()

    from app.services.outbox import emit_event

    await emit_event(
        db,
        "automation.file_link_created",
        subject_type="automation_file_link",
        subject_id=str(link.id),
        audience="owner",
        owner_user_id=user.id,
        payload={
            "link_id": str(link.id),
            "file_id": str(link.file_id) if link.file_id else None,
            "flow_id": link.flow_id or (file.flow_id if file is not None else None),
            "node_id": link.node_id,
            # No URL: the token is the credential, and events are kept and
            # read by every flow. GET /api/automation/links has the URL.
            "expires_at": link.expires_at.isoformat() if link.expires_at else None,
        },
    )
    return link


async def slot_link(
    db: AsyncSession, flow_id: str, node_id: str, *, created_by: uuid.UUID
) -> AutomationFileLink | None:
    """The live slot link ``created_by`` made for a flow node, if one exists.

    The file node reuses it on every run. Another person's slot link is not
    reused: it serves only files its creator may read (see link_target), so
    after the tab changes owner it would keep serving the earlier owner's
    last file while the node reported it as the new file's link.
    """
    now = datetime.now(UTC)
    return (
        await db.execute(
            select(AutomationFileLink)
            .where(
                AutomationFileLink.file_id.is_(None),
                AutomationFileLink.flow_id == flow_id[:64],
                AutomationFileLink.node_id == node_id[:64],
                AutomationFileLink.created_by == created_by,
                AutomationFileLink.is_active.is_(True),
                or_(AutomationFileLink.expires_at.is_(None), AutomationFileLink.expires_at > now),
            )
            .order_by(AutomationFileLink.created_at.desc())
            .limit(1)
        )
    ).scalar_one_or_none()


def is_live(link: AutomationFileLink, now: datetime | None = None) -> bool:
    now = now or datetime.now(UTC)
    if not link.is_active:
        return False
    if link.expires_at is not None and link.expires_at <= now:
        return False
    return not (link.max_downloads is not None and link.download_count >= link.max_downloads)


def ip_allowed(link: AutomationFileLink, client_ip: str) -> bool:
    if not link.allowed_cidrs:
        return True
    try:
        addr = ipaddress.ip_address(client_ip)
    except ValueError:
        return False
    for cidr in link.allowed_cidrs:
        try:
            if addr in ipaddress.ip_network(cidr, strict=False):
                return True
        except ValueError:
            continue
    return False


async def link_target(db: AsyncSession, link: AutomationFileLink) -> AutomationFile | None:
    """The file a link serves now: its own file, or the slot's newest unexpired file.

    A slot link serves only files its creator may read (their own, those
    shared with all, or any file when the creator is an admin), so a link
    made by one person never publishes what another person's run saved.
    """
    now = datetime.now(UTC)
    if link.file_id is not None:
        file = await db.get(AutomationFile, link.file_id)
        if file is None or (not file.pinned and file.expires_at is not None and file.expires_at <= now):
            return None
        return file
    creator = await db.get(User, link.created_by) if link.created_by is not None else None
    readable = []
    if creator is None or not creator.is_active:
        readable = [AutomationFile.visibility == "all"]
    elif creator.role != "admin":
        readable = [or_(AutomationFile.visibility == "all", AutomationFile.owner_user_id == creator.id)]
    return (
        await db.execute(
            select(AutomationFile)
            .where(
                AutomationFile.flow_id == link.flow_id,
                AutomationFile.node_id == link.node_id,
                *readable,
                or_(
                    AutomationFile.pinned.is_(True),
                    AutomationFile.expires_at.is_(None),
                    AutomationFile.expires_at > now,
                ),
            )
            .order_by(AutomationFile.created_at.desc())
            .limit(1)
        )
    ).scalar_one_or_none()


async def resolve_public(db: AsyncSession, token: str, client_ip: str) -> tuple[AutomationFileLink, AutomationFile]:
    """The link and file for a public download, or the one 404 every failure shares."""
    if not links_enabled() or not token or len(token) > 64:
        raise _not_found()
    link = (await db.execute(select(AutomationFileLink).where(AutomationFileLink.token == token))).scalar_one_or_none()
    if link is None or not is_live(link) or not ip_allowed(link, client_ip):
        raise _not_found()
    file = await link_target(db, link)
    if file is None:
        raise _not_found()
    return link, file


async def count_download(db: AsyncSession, link: AutomationFileLink, client_ip: str) -> bool:
    """Claim one download; False when the link's download cap is already used up.

    The cap is checked and the count raised in one UPDATE, so parallel
    pulls can neither lose a count nor pass the cap together.
    """
    claimed = (
        await db.execute(
            update(AutomationFileLink)
            .where(
                AutomationFileLink.id == link.id,
                or_(
                    AutomationFileLink.max_downloads.is_(None),
                    AutomationFileLink.download_count < AutomationFileLink.max_downloads,
                ),
            )
            .values(
                download_count=AutomationFileLink.download_count + 1,
                last_downloaded_at=datetime.now(UTC),
                last_downloaded_ip=client_ip[:45],
            )
            .returning(AutomationFileLink.id)
        )
    ).first()
    await db.commit()
    return claimed is not None


def _mark_revoked(link: AutomationFileLink, user: User) -> None:
    link.is_active = False
    link.revoked_at = datetime.now(UTC)
    link.revoked_by = user.id


async def revoke(db: AsyncSession, link: AutomationFileLink, user: User) -> None:
    """Revoke one link and emit automation.file_link_revoked to the person who created it."""
    from app.services.outbox import emit_event

    _mark_revoked(link, user)
    await emit_event(
        db,
        "automation.file_link_revoked",
        subject_type="automation_file_link",
        subject_id=str(link.id),
        audience="owner",
        owner_user_id=link.created_by,
        payload={"link_id": str(link.id), "file_id": str(link.file_id) if link.file_id else None},
    )


async def revoke_all(db: AsyncSession, admin: User) -> int:
    """Revoke every live link. Emits one automation.file_link_revoked event carrying the count."""
    from app.services.outbox import emit_event

    links = (await db.execute(select(AutomationFileLink).where(*live_links_where()))).scalars().all()
    for link in links:
        _mark_revoked(link, admin)
    if links:
        await emit_event(
            db,
            "automation.file_link_revoked",
            subject_type="automation_file_link",
            audience="owner",
            owner_user_id=admin.id,
            payload={"file_id": None, "count": len(links)},
        )
    return len(links)


def link_payload(link: AutomationFileLink) -> dict:
    return {
        "id": link.id,
        "file_id": link.file_id,
        "flow_id": link.flow_id,
        "node_id": link.node_id,
        "kind": "file" if link.file_id is not None else "slot",
        "url": public_url(link.token),
        "created_by": link.created_by,
        "created_at": link.created_at,
        "expires_at": link.expires_at,
        "max_downloads": link.max_downloads,
        "allowed_cidrs": link.allowed_cidrs or [],
        "download_count": link.download_count,
        "last_downloaded_at": link.last_downloaded_at,
        "live": is_live(link),
    }


def live_links_where(now: datetime | None = None):
    now = now or datetime.now(UTC)
    return (
        AutomationFileLink.is_active.is_(True),
        or_(AutomationFileLink.expires_at.is_(None), AutomationFileLink.expires_at > now),
        or_(
            AutomationFileLink.max_downloads.is_(None),
            AutomationFileLink.download_count < AutomationFileLink.max_downloads,
        ),
    )
