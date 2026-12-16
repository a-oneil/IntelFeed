"""Provider/task tool-capability model.

Some AI tasks are agentic: they only produce their effect by calling tools.
Assigning one to a provider with no tool path silently produces tool-less
output — worst case the entity merge task reports merges that were never
applied.

This module is the single source of truth for both sides of that contract.
It imports nothing from app.* except the plain-data CLI registry, so ORM
models, API routers and workers can all import it without cycles.
"""

from app.ai.cli_registry import CLIS

# Tasks that cannot function without tool execution. Tasks whose tools are
# optional verification aids (e.g. actor_profile_refresh) are deliberately
# excluded — they degrade acceptably on a tool-less provider.
TOOL_REQUIRED_TASKS: frozenset[str] = frozenset(
    {
        "copilot",
        "entity_enrichment_research",
    }
)

# Provider types that run a CLI agent on the AI worker under an account
# sign-in (app/ai/cli_registry.py). None runs unless the operator lists it in
# AI_CLI_PROVIDERS; the default is none.
CLI_PROVIDER_TYPES: frozenset[str] = frozenset(CLIS)
CLI_PROVIDER_LABELS: dict[str, str] = {t: spec.label for t, spec in CLIS.items()}

# Provider types that can call IntelFeed's tools. Every CLI runs its own tool
# loop and reaches the tools through the IntelFeed MCP server. For the others
# IntelFeed runs the loop itself (``stream_agent`` with a tool executor):
# Ollama's ``/api/chat``, the Anthropic Messages API, and
# ``/v1/chat/completions`` for OpenAI-compatible servers.
TOOL_CAPABLE_PROVIDER_TYPES: frozenset[str] = frozenset({"ollama", "claude", "openai_compatible"}) | CLI_PROVIDER_TYPES


def enabled_cli_types(value: str | None) -> frozenset[str]:
    """The CLI provider types an AI_CLI_PROVIDERS value turns on (unknown names ignored)."""
    names = {part.strip().lower() for part in (value or "").split(",")}
    return frozenset(names & CLI_PROVIDER_TYPES)


# Types whose tool calling a provider row can switch off with
# ``config.tools_enabled = false``: OpenAI-compatible servers range from OpenAI
# itself to local servers that handle tools badly or not at all.
TOOLS_TOGGLEABLE_PROVIDER_TYPES: frozenset[str] = frozenset({"openai_compatible"})


# Tasks whose job is web research (assignment ``allowed_tools`` names
# WebSearch). The Anthropic API, and a CLI whose spec says ``web_search``,
# search the web on their own side; the other loops have no search tool, so
# onboarding never routes these tasks to them (an admin still can, by hand).
WEB_SEARCH_TASKS: frozenset[str] = frozenset({"entity_enrichment_research"})
WEB_SEARCH_PROVIDER_TYPES: frozenset[str] = frozenset({"claude"}) | {t for t, spec in CLIS.items() if spec.web_search}


def task_requires_web_search(task_name: str | None) -> bool:
    return task_name in WEB_SEARCH_TASKS


def provider_type_supports_web_search(provider_type: str | None) -> bool:
    return provider_type in WEB_SEARCH_PROVIDER_TYPES


def task_requires_tools(task_name: str | None) -> bool:
    return task_name in TOOL_REQUIRED_TASKS


def provider_type_supports_tools(provider_type: str | None, config: dict | None = None) -> bool:
    """Whether a provider (its type, and for some types its row config) runs tools."""
    if provider_type not in TOOL_CAPABLE_PROVIDER_TYPES:
        return False
    if provider_type in TOOLS_TOGGLEABLE_PROVIDER_TYPES and (config or {}).get("tools_enabled") is False:
        return False
    return True


# Tasks a person's own AI key may answer. One test decides membership: does
# the result belong to the person who clicked? Copilot turns, rule drafts,
# summaries and reports do. Entity links, adjudication verdicts, briefs and
# story spines are read by everyone and stay on the instance's providers,
# whoever started them. The migration that added ai_tasks.allows_user_provider
# seeded the flag from this set; the startup seeder applies it to tasks it
# creates later; the admin can turn it off per task, and on for custom tasks,
# but can't open a task outside this set.
USER_PROVIDER_ELIGIBLE_TASKS: frozenset[str] = frozenset(
    {
        "copilot",
        "detection_rules",
        "hunt_pack",
        "article_summary",
        "threat_assessment",
        "intelligence_briefing",
        "detection_engineering_summary",
        "video_transcript_summary",
        "report_section",
        "report_section_exposure",
        "report_section_flash_alert",
        "report_section_actor_profile",
        "report_section_campaign_tracker",
        "report_section_landscape",
        "report_section_detection",
    }
)

# Provider types a person may register as their own. The CLI types never are:
# each runs a single CLI sign-in shared by the whole instance.
PERSONAL_PROVIDER_TYPES: frozenset[str] = frozenset({"claude", "ollama", "openai_compatible"})

# Provider types whose client falls back to the server's own localhost when
# the row has no address. A personal key of one of these must say where it
# points, or it would run on the instance's GPU under a personal key.
LOCALHOST_DEFAULT_TYPES: frozenset[str] = frozenset({"ollama", "openai_compatible"})
