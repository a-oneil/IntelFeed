# Copilot — request and streaming flow on a CLI provider

For developers working on the copilot. It shows one chat turn from the dock to a CLI provider (here Claude Code; agy is the same) and back. The api picks the provider and conversation; `RemoteCliProvider.stream_agent` sends the CLI run to the AI worker on the `ai_interactive` queue and passes the worker's events from Redis to the browser as SSE. The api saves the turn and holds every write the model asks for until the user confirms it. The Anthropic API, OpenAI-compatible and Ollama providers skip the worker and the MCP server: IntelFeed runs their tool loop in the api and calls the same gate directly.

```mermaid
sequenceDiagram
    participant UI as CopilotDockPanel<br/>(streamCopilotChat)
    participant API as api<br/>POST /api/ai/copilot/stream
    participant Q as Redis
    participant W as celery-worker-ai<br/>(ai_interactive queue, one task at a time)
    participant CLI as claude CLI<br/>(stream-json)
    participant SK as IntelFeed MCP server<br/>(intelfeed-mcp, propose agent token)

    UI->>API: fetch POST {question, conversation_id?, context?}<br/>Authorization: Bearer JWT
    API->>API: resolve_assignment(Caller.user, "copilot")<br/>→ the site's provider (a CLI here), or the person's own key
    API->>API: load/create AIConversation (scope from context)
    API->>API: render system+user prompt<br/>(ambient context + last 20 messages)
    API-->>UI: SSE {type:"conversation", conversation_id}
    API->>Q: send_task run_cli_stream(run_id, ...) → ai_interactive queue
    Q->>W: task pickup
    W->>CLI: spawn claude -p --output-format stream-json<br/>--mcp-config (IntelFeed tools only, no shell, file or fetch tools)
    loop agent turn
        CLI->>SK: IntelFeed tool call (search_entries, write_action ...)
        SK->>API: POST /api/tools/execute (propose token)
        API->>Q: a write: SET copilot:action:{action_id} + RPUSH copilot:staged:{turn_id}
        API-->>SK: read result, or {"status": "awaiting_confirmation"}
        SK-->>CLI: JSON results (nothing written)
        CLI-->>W: stream-json lines (text_delta, tool_use, tool_result)
        W->>Q: RPUSH cli:stream:{run_id} {"kind": ...} (TTL 300s)
        Q-->>API: BLPOP drain
        API-->>UI: SSE data: {type: chunk, tool_call or tool_result}
        opt a tool result follows staged writes
            API->>Q: take copilot:staged:{turn_id} (each call TTL 900s)
            API-->>UI: SSE {type:"confirm_request", action_id, tool_name, proposed} per write
        end
    end
    W->>Q: RPUSH {"kind":"__end__"}
    API->>API: persist user + assistant turn to ai_conversations<br/>(tool_events in message meta)
    opt writes staged after the last tool result
        API-->>UI: SSE {type:"confirm_request", ...} for the rest
    end
    opt the user confirms a write
        UI->>API: POST /api/ai/copilot/confirm {action_id, approved}
        API->>API: run_confirmed: re-check admin tools, run the tool as the user<br/>(a delete's token minted server-side)
        API-->>UI: {status:"executed", result}
    end
    API-->>UI: SSE {type:"done", conversation_id}
```
