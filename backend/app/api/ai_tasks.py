"""AI Task and Assignment management API routes."""

import uuid
from datetime import UTC, datetime, timedelta

import jsonschema
from fastapi import APIRouter, Depends, Path, Query
from sqlalchemy import func, select, text
from sqlalchemy.ext.asyncio import AsyncSession

from app.ai.capabilities import provider_type_supports_tools, task_requires_tools
from app.core.exceptions import AppError
from app.core.security import get_admin_user, get_current_user
from app.database import get_db
from app.models.ai_prompt_template import AIPromptTemplate
from app.models.ai_provider import AIProvider
from app.models.ai_result import AIResult
from app.models.ai_task import AITask
from app.models.ai_task_assignment import AITaskAssignment
from app.models.user import User
from app.schemas.ai import (
    PROMPT_RUN_GROUPS,
    AITaskAssignmentCreate,
    AITaskAssignmentResponse,
    AITaskCreate,
    AITaskResponse,
    AITaskUpdate,
    AITaskUsage,
    BulkAssignmentRequest,
    BulkAssignmentResult,
    BulkAssignmentSkip,
    PromptGroupRoute,
)
from app.services.system_settings import get_prompt_group_routes, set_prompt_group_route

router = APIRouter()


@router.get("", response_model=list[AITaskResponse])
async def list_tasks(
    include_deprecated: bool = Query(False, description="Include tasks flagged as deprecated in the listing"),
    user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    """List AI tasks (system and custom), ordered by category then name. Deprecated tasks are
    hidden unless include_deprecated is set."""
    query = select(AITask).order_by(AITask.category, AITask.name)
    if not include_deprecated:
        query = query.where(AITask.is_deprecated == False)  # noqa: E712
    result = await db.execute(query)
    tasks = result.scalars().all()

    # Prompts that automation flows have run (the gateway writes one
    # activity row per run, named after the task); the Prompts tab shows
    # these as "used by flows".
    from app.models.automation_activity import AutomationActivity

    used = {
        row[0]
        for row in (
            await db.execute(
                select(AutomationActivity.name).where(AutomationActivity.kind == "ai_run").distinct()
            )
        ).all()
    }
    out = []
    for task in tasks:
        item = AITaskResponse.model_validate(task, from_attributes=True)
        item.used_by_flows = task.name in used
        out.append(item)
    return out


@router.post("", response_model=AITaskResponse, status_code=201)
async def create_custom_task(
    body: AITaskCreate,
    user: User = Depends(get_admin_user),
    db: AsyncSession = Depends(get_db),
):
    """Create a custom (non-system) AI task. Task names must be unique (409 on conflict), and a
    supplied output_schema must be a valid JSON Schema object with at least one top-level property."""
    # Check for duplicate name
    existing = await db.execute(select(AITask).where(AITask.name == body.name))
    if existing.scalar_one_or_none():
        raise AppError(code="conflict", message="Task name already exists", status_code=409)

    if body.output_schema is not None:
        _validate_output_schema(body.output_schema)

    task = AITask(
        name=body.name,
        display_name=body.display_name,
        description=body.description,
        category=body.category or "custom",
        default_prompt_template=body.default_prompt_template,
        default_system_template=body.default_system_template,
        output_schema=body.output_schema,
        variables=body.variables,
        is_system=False,
    )
    db.add(task)
    await db.flush()
    await db.refresh(task)
    return task


def _validate_output_schema(schema: dict) -> None:
    """Reject schemas that would break structured-output providers."""
    try:
        jsonschema.Draft202012Validator.check_schema(schema)
    except jsonschema.SchemaError as e:
        raise AppError(
            code="invalid_schema",
            message=f"Not a valid JSON Schema: {e.message}",
            status_code=400,
        ) from e

    if schema.get("type") != "object":
        raise AppError(
            code="invalid_schema",
            message='Output schema must have "type": "object" at the top level',
            status_code=400,
        )
    properties = schema.get("properties")
    if not isinstance(properties, dict) or not properties:
        raise AppError(
            code="invalid_schema",
            message='Output schema must declare at least one top-level property under "properties"',
            status_code=400,
        )
    required = schema.get("required")
    if required is not None:
        if not isinstance(required, list) or not all(isinstance(f, str) for f in required):
            raise AppError(
                code="invalid_schema",
                message='"required" must be a list of property names',
                status_code=400,
            )
        missing_props = [f for f in required if f not in properties]
        if missing_props:
            raise AppError(
                code="invalid_schema",
                message=f"Required fields not declared in properties: {', '.join(missing_props)}",
                status_code=400,
            )


def _validate_output_schema_override(task: AITask, override: dict) -> None:
    """Reject overrides that would break the pipeline code parsing this task."""
    _validate_output_schema(override)

    # Tasks whose defaults mark fields required are parsed by pipeline code
    # (one-pass extraction, link validation, entity maintenance). Dropping
    # one of those fields would break the worker that reads the result.
    default_required = set((task.output_schema or {}).get("required") or [])
    dropped = default_required - set(override.get("required") or [])
    if dropped:
        raise AppError(
            code="invalid_schema",
            message=(
                "The pipeline reads these fields from this task's output, so they must stay "
                f"required: {', '.join(sorted(dropped))}"
            ),
            status_code=400,
        )


@router.patch("/{task_id}", response_model=AITaskResponse)
async def update_task(
    task_id: uuid.UUID = Path(..., description="ID of the AI task to update"),
    body: AITaskUpdate = ...,
    user: User = Depends(get_admin_user),
    db: AsyncSession = Depends(get_db),
):
    """Update reader AI-panel presentation fields and the output schema override."""
    result = await db.execute(select(AITask).where(AITask.id == task_id))
    task = result.scalar_one_or_none()
    if not task:
        raise AppError(code="not_found", message="Task not found", status_code=404)

    updates = body.model_dump(exclude_unset=True)
    if updates.get("allows_user_provider") and task.user_provider_locked:
        raise AppError(
            code="task_site_only",
            message=(
                f"'{task.display_name}' writes results the whole instance reads, "
                "so it always runs on the instance's providers."
            ),
            status_code=400,
        )
    if "category" in updates and task.is_system:
        raise AppError(
            code="forbidden",
            message="System task categories cannot be changed",
            status_code=403,
        )
    if "output_schema" in updates:
        # Custom tasks own their schema outright; system defaults are code-owned
        # (the startup seeder would overwrite an edit on the next deploy anyway).
        if task.is_system:
            raise AppError(
                code="forbidden",
                message="The default schema of a system task cannot be edited. Set a schema override instead.",
                status_code=403,
            )
        schema = updates["output_schema"]
        if schema is not None:
            _validate_output_schema(schema)
    if "output_schema_override" in updates:
        override = updates["output_schema_override"]
        if override is not None:
            if task.output_schema is None:
                raise AppError(
                    code="invalid_schema",
                    message="This task returns free-form text, so it has no output schema to override.",
                    status_code=400,
                )
            _validate_output_schema_override(task, override)
    for field, value in updates.items():
        setattr(task, field, value)

    await db.flush()
    await db.refresh(task)
    return task


@router.delete("/{task_id}", status_code=204)
async def delete_custom_task(
    task_id: uuid.UUID = Path(..., description="ID of the custom AI task to delete"),
    user: User = Depends(get_admin_user),
    db: AsyncSession = Depends(get_db),
):
    """Delete a custom AI task. System tasks cannot be deleted (403)."""
    result = await db.execute(select(AITask).where(AITask.id == task_id))
    task = result.scalar_one_or_none()
    if not task:
        raise AppError(code="not_found", message="Task not found", status_code=404)
    if task.is_system:
        raise AppError(code="forbidden", message="Cannot delete system tasks", status_code=403)
    # Every result points at its task through a plain, required foreign
    # key, so a task that has run stays; deleting it would fail on the
    # first row or leave results pointing at nothing.
    has_results = await db.scalar(select(AIResult.id).where(AIResult.task_id == task_id).limit(1))
    if has_results is not None:
        raise AppError(
            code="task_has_results",
            message="This task has results and cannot be deleted. Disable it instead.",
            status_code=409,
        )
    await db.delete(task)
    await db.flush()


# A failed run: the provider errored, or its output could not be parsed. Kept as
# literal SQL, word for word the predicate of the partial index
# ix_ai_results_failed_created (migration u5v9w3x7y1z4), so the planner can use
# it: bound parameters would hide the match. Counting failures any other way
# reads every run's parsed_result, the bulk of the table.
FAILED_RUN_SQL = (
    "(parsed_result ? '_error' OR (parsed_result ->> '_extraction_status') IN ('provider_error', 'parse_error'))"
)


@router.get("/usage", response_model=list[AITaskUsage])
async def get_task_usage(
    user: User = Depends(get_admin_user),
    db: AsyncSession = Depends(get_db),
):
    """Each prompt's last 30 days (runs, failures, spend), its most recent run in the last 90 days, and
    its active prompt version (admin only). Prompts with no runs and no prompt row are left out.

    Three narrow queries rather than one: runs and spend read only small columns, failures go through
    the failed-runs index, and only the latest run per prompt has its parsed_result read."""
    now = datetime.now(UTC)
    since_30 = now - timedelta(days=30)
    usage: dict[uuid.UUID, AITaskUsage] = {}

    totals = await db.execute(
        select(AIResult.task_id, func.count(AIResult.id), func.coalesce(func.sum(AIResult.cost_estimate), 0))
        .where(AIResult.created_at >= since_30)
        .group_by(AIResult.task_id)
    )
    for task_id, runs, cost in totals.all():
        usage[task_id] = AITaskUsage(task_id=task_id, runs_30d=runs, cost_30d=float(cost))

    failures = await db.execute(
        select(AIResult.task_id, func.count(AIResult.id))
        .where(AIResult.created_at >= since_30, text(FAILED_RUN_SQL))
        .group_by(AIResult.task_id)
    )
    for task_id, fails in failures.all():
        usage.setdefault(task_id, AITaskUsage(task_id=task_id)).failed_30d = fails

    # Rank on small columns first, then read parsed_result for the winners only.
    ranked = (
        select(
            AIResult.id,
            func.row_number().over(partition_by=AIResult.task_id, order_by=AIResult.created_at.desc()).label("rank"),
        )
        .where(AIResult.created_at >= now - timedelta(days=90))
        .subquery()
    )
    last = await db.execute(
        select(AIResult.task_id, AIResult.created_at, AIResult.parsed_result).join(
            ranked, (ranked.c.id == AIResult.id) & (ranked.c.rank == 1)
        )
    )
    for task_id, created_at, parsed in last.all():
        row = usage.setdefault(task_id, AITaskUsage(task_id=task_id))
        parsed = parsed if isinstance(parsed, dict) else {}
        status = parsed.get("_extraction_status")
        row.last_run_at = created_at
        row.last_failed = "_error" in parsed or status in ("provider_error", "parse_error")
        if row.last_failed:
            row.last_error = str(parsed.get("_error") or status)[:300]

    prompts = await db.execute(
        select(AIPromptTemplate.task_id, AIPromptTemplate.version, AIPromptTemplate.created_by).where(
            AIPromptTemplate.is_active.is_(True)
        )
    )
    for task_id, version, created_by in prompts.all():
        row = usage.setdefault(task_id, AITaskUsage(task_id=task_id))
        row.prompt_version = version
        row.prompt_custom = created_by is not None
    return list(usage.values())


def _check_group(group: str) -> None:
    if group not in PROMPT_RUN_GROUPS:
        raise AppError(code="unknown_group", message=f"Unknown prompt group {group!r}", status_code=404)


@router.get("/group-routes", response_model=dict[str, PromptGroupRoute])
async def get_group_routes(
    user: User = Depends(get_admin_user),
    db: AsyncSession = Depends(get_db),
):
    """The provider and model chosen for each group of prompts on the Prompts tab (admin only).
    A group with no choice is absent."""
    return await get_prompt_group_routes(db)


@router.put("/group-routes/{group}", response_model=dict[str, PromptGroupRoute])
async def put_group_route(
    body: PromptGroupRoute,
    group: str = Path(..., description="Run group: article, scheduled, click, copilot, reports, extraction or custom"),
    user: User = Depends(get_admin_user),
    db: AsyncSession = Depends(get_db),
):
    """Store one group's provider and model (admin only). It records the choice; the Prompts tab
    re-points the group's prompts itself. Returns every group's choice."""
    _check_group(group)
    provider = (await db.execute(select(AIProvider).where(AIProvider.id == body.provider_id))).scalar_one_or_none()
    if provider is None or provider.user_id is not None:
        raise AppError(code="not_found", message="Provider not found", status_code=404)
    route = {"provider_id": str(body.provider_id), "model_name": body.model_name}
    return await set_prompt_group_route(db, group, route)


@router.delete("/group-routes/{group}", response_model=dict[str, PromptGroupRoute])
async def delete_group_route(
    group: str = Path(..., description="Run group to clear"),
    user: User = Depends(get_admin_user),
    db: AsyncSession = Depends(get_db),
):
    """Forget one group's choice (admin only); its prompts keep their models. Returns every group's choice."""
    _check_group(group)
    return await set_prompt_group_route(db, group, None)


@router.put("/assignments/bulk", response_model=BulkAssignmentResult)
async def bulk_update_assignments(
    body: BulkAssignmentRequest,
    user: User = Depends(get_admin_user),
    db: AsyncSession = Depends(get_db),
):
    """Move several prompts to a provider/model, switch them on or off, or both, in one request (admin
    only). Each item follows the single-assignment rules: an instance provider only, and never a
    tool-requiring prompt on a provider that can't run tools. Items that can't be applied are skipped
    with the reason; the rest are saved. A stored config is never changed."""
    task_ids = {i.task_id for i in body.items}
    provider_ids = {i.provider_id for i in body.items if i.provider_id}
    tasks = {t.id: t for t in (await db.execute(select(AITask).where(AITask.id.in_(task_ids)))).scalars()}
    providers = {
        p.id: p
        for p in (
            await db.execute(select(AIProvider).where(AIProvider.id.in_(provider_ids), AIProvider.user_id.is_(None)))
        ).scalars()
    }
    existing = {
        a.task_id: a
        for a in (await db.execute(select(AITaskAssignment).where(AITaskAssignment.task_id.in_(task_ids)))).scalars()
    }

    touched: list[AITaskAssignment] = []
    skipped: list[BulkAssignmentSkip] = []
    for item in body.items:
        task = tasks.get(item.task_id)
        if task is None:
            skipped.append(BulkAssignmentSkip(task_id=item.task_id, reason="Prompt not found"))
            continue
        assignment = existing.get(item.task_id)
        if item.provider_id is not None:
            provider = providers.get(item.provider_id)
            if provider is None or not item.model_name:
                skipped.append(BulkAssignmentSkip(task_id=item.task_id, reason="Provider not found or no model given"))
                continue
            config = (assignment.config if assignment else None) or {}
            if task_requires_tools(task.name) and not provider_type_supports_tools(
                provider.provider_type, {**(provider.config or {}), **config}
            ):
                skipped.append(
                    BulkAssignmentSkip(task_id=item.task_id, reason=f"{provider.name} can't run the tools it needs")
                )
                continue
            if assignment is None:
                assignment = AITaskAssignment(
                    created_by=user.id,
                    task_id=task.id,
                    provider_id=provider.id,
                    model_name=item.model_name,
                    is_enabled=True if item.is_enabled is None else item.is_enabled,
                    config={},
                )
                db.add(assignment)
                existing[task.id] = assignment
            else:
                assignment.provider_id = provider.id
                assignment.model_name = item.model_name
        elif assignment is None:
            skipped.append(BulkAssignmentSkip(task_id=item.task_id, reason="No model assigned yet"))
            continue
        if item.is_enabled is not None:
            assignment.is_enabled = item.is_enabled
        if assignment not in touched:
            touched.append(assignment)

    await db.flush()
    names = {p.id: p.name for p in providers.values()}
    missing = {a.provider_id for a in touched} - names.keys()
    if missing:
        rows = await db.execute(select(AIProvider.id, AIProvider.name).where(AIProvider.id.in_(missing)))
        names.update(dict(rows.all()))
    return BulkAssignmentResult(
        updated=[
            AITaskAssignmentResponse(
                id=a.id,
                created_by=a.created_by,
                task_id=a.task_id,
                provider_id=a.provider_id,
                model_name=a.model_name,
                is_enabled=a.is_enabled,
                config=a.config,
                task_name=tasks[a.task_id].name,
                provider_name=names.get(a.provider_id),
            )
            for a in touched
        ],
        skipped=skipped,
    )


@router.get("/assignments/all", response_model=list[AITaskAssignmentResponse])
async def get_all_task_assignments(
    user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    """Get all task assignments in a single request."""
    result = await db.execute(
        select(AITaskAssignment, AITask.name, AIProvider.name)
        .join(AITask, AITask.id == AITaskAssignment.task_id)
        .join(AIProvider, AIProvider.id == AITaskAssignment.provider_id)
    )
    return [
        AITaskAssignmentResponse(
            id=a.id,
            created_by=a.created_by,
            task_id=a.task_id,
            provider_id=a.provider_id,
            model_name=a.model_name,
            is_enabled=a.is_enabled,
            config=a.config,
            task_name=task_name,
            provider_name=provider_name,
        )
        for a, task_name, provider_name in result.all()
    ]


@router.get("/{task_id}/assignments", response_model=AITaskAssignmentResponse | None)
async def get_task_assignment(
    task_id: uuid.UUID = Path(..., description="ID of the AI task to fetch the assignment for"),
    user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    """Get the provider/model assignment for a task, or null when the task has no assignment yet."""
    result = await db.execute(
        select(AITaskAssignment, AITask.name, AIProvider.name)
        .join(AITask, AITask.id == AITaskAssignment.task_id)
        .join(AIProvider, AIProvider.id == AITaskAssignment.provider_id)
        .where(
            AITaskAssignment.task_id == task_id,
        )
    )
    row = result.first()
    if not row:
        return None

    assignment, task_name, provider_name = row
    return AITaskAssignmentResponse(
        id=assignment.id,
        created_by=assignment.created_by,
        task_id=assignment.task_id,
        provider_id=assignment.provider_id,
        model_name=assignment.model_name,
        is_enabled=assignment.is_enabled,
        config=assignment.config,
        task_name=task_name,
        provider_name=provider_name,
    )


@router.put("/{task_id}/assignments", response_model=AITaskAssignmentResponse)
async def upsert_task_assignment(
    task_id: uuid.UUID = Path(..., description="ID of the AI task to assign a provider/model to"),
    body: AITaskAssignmentCreate = ...,
    user: User = Depends(get_admin_user),
    db: AsyncSession = Depends(get_db),
):
    """Create or replace the provider/model assignment for a task. Rejects assigning an agentic
    (tool-requiring) task to a provider type that cannot run tools. Omitting config leaves any
    stored assignment config untouched."""
    # Verify task exists
    task_result = await db.execute(select(AITask).where(AITask.id == task_id))
    task = task_result.scalar_one_or_none()
    if not task:
        raise AppError(code="not_found", message="Task not found", status_code=404)

    # Verify provider exists and is the instance's: a personal key answers
    # its owner's routes, never a site assignment.
    prov_result = await db.execute(
        select(AIProvider).where(AIProvider.id == body.provider_id, AIProvider.user_id.is_(None))
    )
    provider = prov_result.scalar_one_or_none()
    if not provider:
        raise AppError(code="not_found", message="Provider not found", status_code=404)

    effective = {**(provider.config or {}), **(body.config or {})}
    if task_requires_tools(task.name) and not provider_type_supports_tools(provider.provider_type, effective):
        raise AppError(
            code="provider_incompatible",
            message=(
                f"'{task.display_name}' is agentic and requires a provider that can run tools; "
                f"'{provider.name}' ({provider.provider_type}) has tool calling turned off."
            ),
            status_code=400,
        )

    # Upsert
    result = await db.execute(
        select(AITaskAssignment).where(
            AITaskAssignment.task_id == task_id,
        )
    )
    assignment = result.scalar_one_or_none()

    if assignment:
        assignment.provider_id = body.provider_id
        assignment.model_name = body.model_name
        assignment.is_enabled = body.is_enabled
        if body.config is not None:
            assignment.config = body.config
    else:
        assignment = AITaskAssignment(
            created_by=user.id,
            task_id=task_id,
            provider_id=body.provider_id,
            model_name=body.model_name,
            is_enabled=body.is_enabled,
            config=body.config or {},
        )
        db.add(assignment)

    await db.flush()
    await db.refresh(assignment)

    return AITaskAssignmentResponse(
        id=assignment.id,
        created_by=assignment.created_by,
        task_id=assignment.task_id,
        provider_id=assignment.provider_id,
        model_name=assignment.model_name,
        is_enabled=assignment.is_enabled,
        config=assignment.config,
        task_name=task.name,
        provider_name=provider.name,
    )
