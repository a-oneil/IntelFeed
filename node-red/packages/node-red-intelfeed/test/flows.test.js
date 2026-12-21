"use strict";

// Every shipped flow (examples/ and system/) must load in the locked-down
// runtime: valid JSON, node types that exist there, wires that lead
// somewhere, and event types the in node's picker lists.

const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");

const ROOT = path.join(__dirname, "..");

// Core Node-RED nodes a shipped flow may use. http in, http response and
// the websocket nodes are left out on purpose: flow-built endpoints are
// not served (settings.js, nginx.conf), so a flow that needs one cannot work.
const CORE_TYPES = [
    "tab", "comment", "junction", "inject", "debug", "catch", "status", "link in", "link out",
    "function", "switch", "change", "template", "delay", "join", "split", "http request",
];

function intelfeedTypes() {
    const src = fs.readFileSync(path.join(ROOT, "nodes", "intelfeed.js"), "utf8");
    return [...src.matchAll(/registerType\("([^"]+)"/g)].map((m) => m[1]);
}

// The event types the in node's picker lists (EVENT_GROUPS in nodes/intelfeed.html).
function eventTypes() {
    const html = fs.readFileSync(path.join(ROOT, "nodes", "intelfeed.html"), "utf8");
    const start = html.indexOf("var EVENT_GROUPS = [");
    const block = html.slice(start, html.indexOf("\n        ];", start));
    return new Set([...block.matchAll(/"([a-z_]+\.[a-z_]+)"/g)].map((m) => m[1]));
}

function flowFiles() {
    const files = [];
    const walk = (dir) => {
        for (const f of fs.readdirSync(dir, { withFileTypes: true })) {
            const p = path.join(dir, f.name);
            if (f.isDirectory()) walk(p);
            else if (f.name.endsWith(".json")) files.push(p);
        }
    };
    walk(path.join(ROOT, "examples"));
    walk(path.join(ROOT, "system"));
    return files.sort();
}

const FILES = flowFiles();
const KNOWN_TYPES = new Set([...CORE_TYPES, ...intelfeedTypes()]);
const EVENTS = eventTypes();

test("there are flows to check, and the picker lists event types", () => {
    assert.ok(FILES.length > 0);
    assert.ok(EVENTS.size > 0);
});

// Tab labels are sentence case: a capital to start, then capitals only on
// names and acronyms. A word in Title Case that is not listed here fails.
const PROPER = new Set([
    "AiTM", "ATT&CK", "Discord", "EDR", "Git", "GreyNoise", "Jira", "MISP", "My", "PoC", "Radar", "Slack", "Stack",
    "VirusTotal",
]);
test("flow labels are sentence case", () => {
    for (const file of FILES) {
        const label = JSON.parse(fs.readFileSync(file, "utf8")).find((n) => n.type === "tab").label;
        const words = label.split(/[\s/:(),-]+/).filter(Boolean);
        for (const word of words.slice(1)) {
            const titleCase = /^[A-Z][a-z]/.test(word);
            assert.ok(!titleCase || PROPER.has(word), `"${label}": write "${word}" in lower case, or list it as a name`);
        }
    }
});

for (const file of FILES) {
    const name = path.relative(ROOT, file);
    test(`${name} is a valid flow`, () => {
        const flow = JSON.parse(fs.readFileSync(file, "utf8"));
        assert.ok(Array.isArray(flow), "a flow file is a JSON array of nodes");

        const tabs = flow.filter((n) => n.type === "tab");
        assert.equal(tabs.length, 1, "exactly one tab");
        assert.ok(tabs[0].label, "the tab has a label");
        assert.ok(tabs[0].info, "the tab has a description");

        const ids = new Set();
        for (const node of flow) {
            assert.ok(node.id, "every node has an id");
            assert.ok(!ids.has(node.id), `duplicate node id ${node.id}`);
            ids.add(node.id);
            assert.ok(KNOWN_TYPES.has(node.type), `unknown node type "${node.type}"`);
            if (node.type !== "tab") assert.equal(node.z, tabs[0].id, `${node.id} belongs to the tab`);
        }
        for (const node of flow) {
            for (const target of (node.wires || []).flat()) {
                assert.ok(ids.has(target), `${node.id} is wired to a missing node ${target}`);
            }
            if (node.type === "intelfeed-in") {
                const types = String(node.types || "").split(",").map((s) => s.trim()).filter(Boolean);
                assert.ok(types.length > 0, `${node.id} names no event type, so it would receive every event`);
                for (const type of types) {
                    assert.ok(EVENTS.has(type), `${node.id} listens for "${type}", which the backend does not emit`);
                }
                // A field the flow leaves out opens empty in the editor, and
                // an empty catch-up means "replay everything".
                assert.ok(Number(node.catchUpMinutes) >= 0 && node.catchUpMinutes !== "", `${node.id} sets no catch-up limit`);
            }
            if (node.type === "intelfeed-webhook-in") {
                assert.ok(node.webhookId || node.webhookName, `${node.id} names no webhook`);
                assert.ok(Number(node.catchUpMinutes) >= 0 && node.catchUpMinutes !== "", `${node.id} sets no catch-up limit`);
            }
            if (node.type === "function") {
                // The webhook.received event does not hold the request body.
                assert.doesNotMatch(node.func, /event\.payload\.body/, `${node.id} reads a request body from an event`);
                assert.doesNotMatch(node.func, /PASTE|api[_-]?key\s*[:=]\s*['"][^'"]+['"]/i, `${node.id} holds a secret placeholder`);
            }
        }
        if (name.startsWith("system")) {
            assert.ok(flow.every((n) => n.id.startsWith("if-sys-")), "system flows use fixed if-sys- ids");
        }
    });
}

// ── What a flow reads must be there ───────────────────────────────────
// A flow can be valid JSON with good wiring and still do nothing useful:
// a {{…}} that names a field no earlier node sets renders empty, and a
// node that needs an entry fails when the event carries none. These checks
// walk each flow's wiring and compare what a node reads with what the
// nodes before it provide.

// The keys of the facts object (GET /api/automation/entries/{id}/facts).
const FACT_KEYS = new Set([
    "entry_id", "feed", "author", "title", "summary", "url", "app_url", "published_at", "priority_score",
    "has_note", "signals", "cves", "observables", "entities", "tags", "is_read", "is_starred",
    "is_bookmarked", "watched_entities", "content_text",
]);

// Event types that carry an entry id, so the in node can attach facts.
const hasEntry = (type) =>
    type.startsWith("entry.") ||
    type.startsWith("correlation.") ||
    ["observable.captured", "observable.created", "signal.fired", "stack.product_mentioned", "watch.entity_mentioned"].includes(type);

// The payload fields of each event type that a shipped flow reads with
// {{event.payload.…}}. Copied from the backend's emit_event call for the
// type; add a type here, from that call, when a flow starts reading its payload.
const PAYLOAD_KEYS = {
    "cve.poc_published": ["count", "previous_count", "max_stars", "urls", "app_url"],
    "cve.kev_added": ["app_url", "cvss", "vendor", "product", "name", "date_added", "due_date", "ransomware_use"],
    "daily_summary.generated": ["status", "day", "generated", "reason", "summary", "error"],
    "hunt_pack.drafted": ["entity_key", "name", "app_url", "scope", "append"],
    "job.completed": ["task_id", "job", "task_name", "by", "duration_ms", "result", "counts"],
    "ransomware.disclosure": [
        "group_id", "group_name", "disclosure_id", "victim_name", "victim_domain", "sector", "country_id", "posted_at",
    ],
    "thread.peaked": ["title", "app_url", "peak_at", "previous_peak_at"],
    "webhook.received": ["webhook_id", "name", "delivery_id", "content_type", "size", "headers"],
};

// Fields of IntelFeed nodes that take {{…}}.
const TEMPLATE_FIELDS = ["title", "link", "message", "to", "subject", "body", "filename", "query", "value", "args", "path"];
// IntelFeed nodes whose msg.payload is an object, not text.
const OBJECT_OUTPUT = new Set([
    "intelfeed-in", "intelfeed-webhook-in", "intelfeed-facts", "intelfeed-entries", "intelfeed-entry", "intelfeed-extract", "intelfeed-ai",
    "intelfeed-collect", "intelfeed-format", "intelfeed-webhook", "intelfeed-email", "intelfeed-file",
    "intelfeed-link", "intelfeed-tool", "intelfeed-api",
]);
const NEEDS_ENTRY = new Set(["intelfeed-filter", "intelfeed-entry", "intelfeed-extract", "intelfeed-collect", "intelfeed-facts"]);

function upstreamOf(flow) {
    const direct = new Map(flow.map((n) => [n.id, []]));
    for (const node of flow) {
        for (const target of (node.wires || []).flat()) direct.get(target).push(node);
    }
    const all = new Map();
    const walk = (id, seen) => {
        for (const parent of direct.get(id)) {
            if (seen.has(parent.id)) continue;
            seen.add(parent.id);
            walk(parent.id, seen);
        }
        return seen;
    };
    const byId = new Map(flow.map((n) => [n.id, n]));
    for (const node of flow) all.set(node.id, [...walk(node.id, new Set())].map((id) => byId.get(id)));
    return { direct, all };
}

// Does a function or change node before this one set msg.<name>?
function setsProperty(nodes, name) {
    return nodes.some(
        (n) =>
            (n.type === "function" && new RegExp(`msg\\.${name}\\b\\s*=[^=]`).test(n.func || "")) ||
            (n.type === "change" && (n.rules || []).some((r) => r.t === "set" && r.p === name))
    );
}

function inTypes(nodes) {
    return nodes
        .filter((n) => n.type === "intelfeed-in")
        .flatMap((n) => String(n.types).split(",").map((s) => s.trim()).filter(Boolean));
}

// True when the message reaching a node has an entry: every in node before
// it listens only for entry-carrying events, or a node on the way loads one.
function entryAvailable(before) {
    if (before.some((n) => n.type === "intelfeed-facts" || n.type === "intelfeed-filter")) return true;
    if (setsProperty(before, "entry_id") || setsProperty(before, "entry")) return true;
    const types = inTypes(before);
    return types.length > 0 && types.every(hasEntry);
}

function checkReads(nodes) {
    const flow = nodes.filter((n) => n.type !== "tab");
    const { direct, all } = upstreamOf(flow);

    for (const node of flow) {
        const before = all.get(node.id);
        const parents = direct.get(node.id);
        const where = `${node.id} (${node.type})`;

        if (NEEDS_ENTRY.has(node.type)) {
            const batch = node.type === "intelfeed-facts" && before.some((n) => n.type === "intelfeed-entries");
            assert.ok(batch || entryAvailable(before), `${where} needs an entry, and nothing before it provides one`);
        }
        if (node.type === "function" && /msg\.entry\b(?!_)/.test(node.func || "")) {
            assert.ok(entryAvailable(before), `${where} reads msg.entry, and nothing before it provides one`);
        }
        if (node.type === "intelfeed-file" && !/\.json$/.test(node.filename || "")) {
            assert.ok(
                !parents.some((p) => OBJECT_OUTPUT.has(p.type)),
                `${where} would save a JSON object as "${node.filename}"; set msg.payload to the text first`
            );
        }
        if (!node.type.startsWith("intelfeed-")) continue;

        for (const field of TEMPLATE_FIELDS) {
            const text = node[field];
            if (typeof text !== "string" || !text) continue;
            assert.doesNotMatch(
                text,
                /(^|[^{])\{[a-z_][\w.]*\}(?!\})/i,
                `${where}.${field} has a {single-brace} placeholder, which is sent as written`
            );
            for (const [, ref] of text.matchAll(/\{\{\s*([\w.$]+)\s*\}\}/g)) {
                const [root, second, third] = ref.split(".");
                if (root === "entry") {
                    assert.ok(entryAvailable(before), `${where}.${field} reads {{${ref}}}, and nothing before it provides an entry`);
                    assert.ok(FACT_KEYS.has(second), `${where}.${field}: the facts have no "${second}"`);
                } else if (root === "event") {
                    const types = inTypes(before);
                    assert.ok(types.length > 0, `${where}.${field} reads {{${ref}}} with no in node before it`);
                    if (second === "payload" && third) {
                        for (const type of types) {
                            assert.ok(PAYLOAD_KEYS[type], `${where}.${field}: list ${type}'s payload fields in PAYLOAD_KEYS`);
                            assert.ok(PAYLOAD_KEYS[type].includes(third), `${where}.${field}: ${type} has no payload field "${third}"`);
                        }
                    }
                } else if (root === "ai") {
                    assert.ok(before.some((n) => n.type === "intelfeed-ai"), `${where}.${field} reads {{${ref}}} with no ai node before it`);
                } else if (root === "payload" && !second) {
                    assert.ok(
                        !parents.some((p) => OBJECT_OUTPUT.has(p.type)),
                        `${where}.${field} prints {{payload}}, which is an object here and renders as [object Object]`
                    );
                } else if (!["payload", "topic", "entry_id", "entry_ids", "file_id", "link_id", "publicUrl", "download"].includes(root)) {
                    assert.ok(setsProperty(before, root), `${where}.${field} reads {{${ref}}}, and no node before it sets msg.${root}`);
                }
            }
        }
    }
}

for (const file of FILES) {
    const name = path.relative(ROOT, file);
    test(`${name} reads only what earlier nodes provide`, () => {
        checkReads(JSON.parse(fs.readFileSync(file, "utf8")));
    });
}

// The checks themselves: each of these flows has one of the mistakes.
const chain = (...nodes) => nodes.map((n, i) => ({ id: `n${i}`, wires: i + 1 < nodes.length ? [[`n${i + 1}`]] : [[]], ...n }));

// A message a person reads names things; it never shows a row id. An
// event's subject_id is a row id for most types, and so is any payload
// field ending in _id. The exceptions are listed, each with its reason.
const READABLE_SUBJECT = new Set(["cve.kev_added"]); // the subject is the CVE id
const SHOWN_FIELDS = ["title", "message", "subject", "body"];
// Function nodes that read subject_id without printing a row id.
const SUBJECT_ID_USES = {
    "if-jira-on-kev11-n2": "the subject of cve.kev_added is the CVE id",
    "if-pagerduty-esc1-n2": "the subject of cve.kev_added is the CVE id",
    "if-ops-health-a1-n2": "printed for enrichment.breaker_opened only, where it is the source's name",
    "if-stack-events1-n6": "a dedupe key, never shown",
    "if-new-poc-alert-n2": "the subject of cve.poc_published is the CVE id",
};
function checkNoRawIds(nodes) {
    const flow = nodes.filter((n) => n.type !== "tab");
    const { all } = upstreamOf(flow);
    for (const node of flow) {
        const where = `${node.id} (${node.type})`;
        const types = inTypes(all.get(node.id));
        for (const field of SHOWN_FIELDS) {
            const text = node[field];
            if (typeof text !== "string" || !node.type.startsWith("intelfeed-")) continue;
            for (const [, ref] of text.matchAll(/\{\{\s*([\w.$]+)\s*\}\}/g)) {
                const leaf = ref.split(".").pop();
                if (ref === "event.subject_id") {
                    assert.ok(types.length > 0 && types.every((t) => READABLE_SUBJECT.has(t)), `${where}.${field} prints {{${ref}}}, a row id; print a name`);
                } else {
                    assert.ok(!/(^|_)ids?$/.test(leaf), `${where}.${field} prints {{${ref}}}, a row id; print a name`);
                }
            }
        }
        // The format node prints the title above the message, as a link.
        if (node.type === "intelfeed-format" && node.title && node.title === node.title.trim()) {
            for (const [whole] of node.title.matchAll(/\{\{\s*[\w.$]+\s*\}\}/g)) {
                assert.ok(!(node.message || "").includes(whole), `${where}.message repeats ${whole} from the title`);
            }
        }
        if (node.type === "function") {
            const func = node.func || "";
            assert.doesNotMatch(func, /JSON\.stringify\(\s*(ev|msg\.event|event)\b/, `${where} prints a whole event, ids and all`);
            if (/\bsubject_id\b/.test(func)) {
                assert.ok(SUBJECT_ID_USES[node.id], `${where} reads subject_id; print a name, or list the node in SUBJECT_ID_USES with the reason`);
            }
        }
    }
}
for (const file of FILES) {
    const name = path.relative(ROOT, file);
    test(`${name} shows no row ids`, () => {
        checkNoRawIds(JSON.parse(fs.readFileSync(file, "utf8")));
    });
}
test("the check catches a row id in a message", () => {
    const format = (message, types = "hunt_pack.drafted") => chain({ type: "intelfeed-in", types }, { type: "intelfeed-format", message });
    assert.throws(() => checkNoRawIds(format("for {{event.subject_id}}")), /a row id/);
    assert.throws(() => checkNoRawIds(format("see {{event.payload.group_id}}")), /a row id/);
    checkNoRawIds(format("{{event.subject_id}} is now in KEV", "cve.kev_added"));
    checkNoRawIds(format("for {{event.payload.name}}"));
    const titled = chain({ type: "intelfeed-in", types: "entry.created" }, { type: "intelfeed-format", title: "{{entry.title}}", message: "New: {{entry.title}}" });
    assert.throws(() => checkNoRawIds(titled), /repeats/);
    const fn = (func) => chain({ type: "intelfeed-in", types: "job.failed" }, { type: "function", func });
    assert.throws(() => checkNoRawIds(fn("msg.payload = JSON.stringify(ev.payload); return msg;")), /whole event/);
    assert.throws(() => checkNoRawIds(fn("msg.payload = ev.type + ev.subject_id; return msg;")), /SUBJECT_ID_USES/);
});

// Ingest already links TTPs and CVEs (autolink) and queues the AI analysis
// that finds actors and malware. An extract node for one of those, after an
// event the pipeline emits for a new article, repeats that work; for actors
// and malware it also starts an AI call ahead of the queued one. Detection
// rules are different: the regex extract stage is off unless a feed turns
// it on.
const INGEST_EVENTS = new Set(["entry.created", "entry.pipeline_completed", "entry.analyzed"]);
function checkNoRepeatedExtraction(nodes) {
    const flow = nodes.filter((n) => n.type !== "tab");
    const { all } = upstreamOf(flow);
    for (const node of flow) {
        if (node.type !== "intelfeed-extract" || node.kind === "detection_rules") continue;
        const repeated = inTypes(all.get(node.id)).filter((t) => INGEST_EVENTS.has(t));
        assert.equal(repeated.length, 0, `${node.id} extracts ${node.kind} after ${repeated[0]}, which ingest has already done`);
    }
}
for (const file of FILES) {
    const name = path.relative(ROOT, file);
    test(`${name} does not repeat ingest extraction`, () => {
        checkNoRepeatedExtraction(JSON.parse(fs.readFileSync(file, "utf8")));
    });
}
test("the check catches an extraction ingest has already done", () => {
    const flow = (kind) => chain({ type: "intelfeed-in", types: "entry.pipeline_completed" }, { type: "intelfeed-extract", kind });
    assert.throws(() => checkNoRepeatedExtraction(flow("threat_actors")), /ingest has already done/);
    checkNoRepeatedExtraction(flow("detection_rules"));
    checkNoRepeatedExtraction(chain({ type: "inject" }, { type: "intelfeed-entries" }, { type: "intelfeed-extract", kind: "cves" }));
});
const BROKEN = {
    "an entry field on a scheduled digest": [
        chain({ type: "inject" }, { type: "intelfeed-entries" }, { type: "intelfeed-format", title: "{{entry.title}}" }),
        /nothing before it provides an entry/,
    ],
    "a filter fed a list of entries": [
        chain({ type: "inject" }, { type: "intelfeed-entries" }, { type: "intelfeed-filter" }),
        /needs an entry/,
    ],
    "an entry action on an event with no entry": [
        chain({ type: "intelfeed-in", types: "stack.product_mentioned,cve.affects_stack" }, { type: "intelfeed-entry" }),
        /needs an entry/,
    ],
    "a payload field the event does not have": [
        chain({ type: "intelfeed-in", types: "hunt_pack.drafted" }, { type: "intelfeed-format", message: "{{event.payload.title}}" }),
        /no payload field "title"/,
    ],
    "an event type with no listed payload": [
        chain({ type: "intelfeed-in", types: "vendor.created" }, { type: "intelfeed-format", message: "{{event.payload.name}}" }),
        /PAYLOAD_KEYS/,
    ],
    "a single-brace placeholder": [
        chain({ type: "intelfeed-in", types: "entry.created" }, { type: "intelfeed-format", message: "IOCs: {observables}" }),
        /single-brace/,
    ],
    "an object printed as text": [
        chain({ type: "inject" }, { type: "intelfeed-entries" }, { type: "intelfeed-ai" }, { type: "intelfeed-format", message: "{{payload}}" }),
        /\[object Object\]/,
    ],
    "an AI result saved as Markdown": [
        chain({ type: "inject" }, { type: "intelfeed-entries" }, { type: "intelfeed-ai" }, { type: "intelfeed-file", filename: "roundup.md" }),
        /would save a JSON object/,
    ],
    "a field no node sets": [
        chain({ type: "intelfeed-in", types: "entry.created" }, { type: "intelfeed-format", message: "{{c2_list}}" }),
        /no node before it sets msg\.c2_list/,
    ],
    "an unknown facts field": [
        chain({ type: "intelfeed-in", types: "entry.created" }, { type: "intelfeed-format", message: "{{entry.headline}}" }),
        /the facts have no "headline"/,
    ],
    "a function reading an entry the event does not carry": [
        chain({ type: "intelfeed-in", types: "user.mentioned" }, { type: "function", func: "msg.payload = msg.entry.title; return msg;" }),
        /reads msg\.entry/,
    ],
};
for (const [mistake, [flow, message]] of Object.entries(BROKEN)) {
    test(`the checks catch ${mistake}`, () => {
        assert.throws(() => checkReads(flow), message);
    });
}

// ── API responses read by function nodes ─────────────────────────────
// A function node wired after an intelfeed api GET reads the response's
// fields by name (r.rule_content). A wrong name is undefined at run time,
// not an error, so the names are checked here against the response
// schemas in backend/app/schemas. Each entry: the path, the schema class
// of one row, and the variable the function node holds a row in.
const API_SHAPES = [
    { path: /^\/api\/detection-rules\/[^/?]+$/, schema: "DetectionRuleResponse", row: "r" },
    { path: /^\/api\/detection-rules\?/, schema: "DetectionRuleListItem", row: "r" },
    { path: /^\/api\/observables\?/, schema: "ObservableResponse", row: "o" },
];
const SCHEMAS = path.join(ROOT, "..", "..", "..", "backend", "app", "schemas", "intelligence.py");

// The field names of one pydantic class in the schemas file.
function schemaFields(source, name) {
    const start = source.search(new RegExp(`^class ${name}\\(`, "m"));
    assert.ok(start >= 0, `no schema class ${name}`);
    const rest = source.slice(start).split("\n").slice(1);
    const fields = new Set();
    for (const line of rest) {
        if (/^\S/.test(line)) break;
        const field = /^ {4}([a-z_][a-z0-9_]*)\s*:/.exec(line);
        if (field) fields.add(field[1]);
    }
    return fields;
}

function checkApiReads(nodes, source) {
    const byId = new Map(nodes.map((n) => [n.id, n]));
    let checked = 0;
    for (const api of nodes) {
        if (api.type !== "intelfeed-api" || (api.method || "GET") !== "GET") continue;
        for (const id of (api.wires || []).flat()) {
            const reader = byId.get(id);
            if (!reader || reader.type !== "function") continue;
            const shape = API_SHAPES.find((s) => s.path.test(api.path));
            assert.ok(shape, `${api.path}: add its response schema to API_SHAPES`);
            const fields = schemaFields(source, shape.schema);
            for (const [, field] of reader.func.matchAll(new RegExp(`\\b${shape.row}\\.([A-Za-z_][A-Za-z0-9_]*)`, "g"))) {
                assert.ok(fields.has(field), `${api.path}: ${shape.schema} has no "${field}"`);
                checked += 1;
            }
        }
    }
    return checked;
}

// The schemas are outside this package: present in the repository (and in
// CI), absent when only the package is copied into the Node-RED image.
const HAVE_SCHEMAS = fs.existsSync(SCHEMAS);

test("function nodes read only fields the API response has", { skip: !HAVE_SCHEMAS && "backend schemas not present" }, () => {
    const source = fs.readFileSync(SCHEMAS, "utf8");
    let checked = 0;
    for (const file of FILES) checked += checkApiReads(JSON.parse(fs.readFileSync(file, "utf8")), source);
    assert.ok(checked >= 10, `only ${checked} field reads were checked`);
});

test("the API response check catches a wrong field and an unlisted path", { skip: !HAVE_SCHEMAS && "backend schemas not present" }, () => {
    const source = fs.readFileSync(SCHEMAS, "utf8");
    const flow = (apiPath, func) =>
        chain({ type: "inject" }, { type: "intelfeed-api", method: "GET", path: apiPath }, { type: "function", func });
    assert.throws(() => checkApiReads(flow("/api/detection-rules/{{event.subject_id}}", "return r.content;"), source), /has no "content"/);
    assert.throws(() => checkApiReads(flow("/api/observables?limit=5", "return o.confidence;"), source), /has no "confidence"/);
    assert.throws(() => checkApiReads(flow("/api/detection-rules?limit=5", "return r.ttps;"), source), /has no "ttps"/);
    assert.throws(() => checkApiReads(flow("/api/campaigns?limit=5", "return c.name;"), source), /API_SHAPES/);
    assert.equal(checkApiReads(flow("/api/observables?limit=5", "return o.current_confidence;"), source), 1);
});
