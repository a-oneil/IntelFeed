/**
 * IntelFeed's Node-RED settings. Baked into the image (the container starts
 * with `-s` pointing here), so nothing under /data can weaken it.
 *
 * Identity: the editor has no login of its own. Every admin request carries
 * X-IntelFeed-Automation (the nginx proxy copies it from the if_nr cookie,
 * or a caller sends an IntelFeed PAT/JWT directly), and tokens() asks
 * IntelFeed's introspect endpoint who that is. Flipping the access toggle or
 * revoking the account takes effect within the cache below.
 *
 * Lockdown: palette installs, uploads, projects and diagnostics are off.
 * The full palette is available to everyone allowed into the editor.
 */

"use strict";

const API = process.env.INTELFEED_API_URL || "http://frontend";
const TOKEN = process.env.INTELFEED_TOKEN || "";

const INTROSPECT_CACHE_MS = 30 * 1000;
const cache = new Map(); // token -> { at, user | null }

async function introspect(token) {
    const hit = cache.get(token);
    if (hit && Date.now() - hit.at < INTROSPECT_CACHE_MS) {
        return hit.user;
    }
    let user = null;
    try {
        const resp = await fetch(`${API}/api/automation/editor/introspect`, {
            method: "POST",
            headers: {
                "Content-Type": "application/json",
                Authorization: `Bearer ${TOKEN}`,
            },
            body: JSON.stringify({ token }),
            signal: AbortSignal.timeout(5000),
        });
        if (resp.ok) {
            const body = await resp.json();
            user = { username: body.username, permissions: body.permissions || "*" };
        }
    } catch (err) {
        console.log("introspect failed: " + err);
    }
    cache.set(token, { at: Date.now(), user });
    if (cache.size > 512) {
        cache.clear();
    }
    return user;
}

// One deploy = one report to IntelFeed: who saved, and the tabs as they now
// are. The audit event itself carries only the user, so the handler reads
// the flows back from this runtime's own admin API (its token resolves
// through the same introspect) and sends tab ids, labels and disabled
// flags — never node contents or credentials.
let auditTimer = null;
let auditUser = null;

function reportDeploy() {
    const username = auditUser;
    auditUser = null;
    if (!username) return;
    const base = `http://127.0.0.1:${module.exports.uiPort}${module.exports.httpAdminRoot}`;
    fetch(`${base}flows`, { headers: { "x-intelfeed-automation": TOKEN } })
        .then((r) => r.json())
        .then((flows) => {
            const tabs = (Array.isArray(flows) ? flows : flows.flows || [])
                .filter((n) => n.type === "tab")
                .map((n) => ({ tab_id: n.id, label: n.label || "", disabled: !!n.disabled }));
            return fetch(`${API}/api/automation/editor/audit`, {
                method: "POST",
                headers: {
                    "Content-Type": "application/json",
                    Authorization: `Bearer ${TOKEN}`,
                },
                // A full deploy carries every tab, so rows for the rest go.
                body: JSON.stringify({ username, tabs, prune: true }),
                signal: AbortSignal.timeout(5000),
            });
        })
        .catch((err) => console.log("deploy audit failed: " + err));
}

// A single tab added or changed through the admin API's /flow routes
// (Templates' Add, the system flows installer) reports just that tab, so
// adding one never reassigns the owner of every other tab.
function reportRemoved(username, tabId) {
    if (!tabId) return;
    fetch(`${API}/api/automation/editor/audit`, {
        method: "POST",
        headers: { "Content-Type": "application/json", Authorization: `Bearer ${TOKEN}` },
        body: JSON.stringify({ username: username || null, tabs: [], removed: [tabId] }),
        signal: AbortSignal.timeout(5000),
    }).catch((err) => console.log("flow audit failed: " + err));
}

function reportTab(username, tabId) {
    if (!username || !tabId) return;
    const base = `http://127.0.0.1:${module.exports.uiPort}${module.exports.httpAdminRoot}`;
    fetch(`${base}flow/${encodeURIComponent(tabId)}`, { headers: { "x-intelfeed-automation": TOKEN } })
        .then((r) => (r.ok ? r.json() : Promise.reject(new Error(`HTTP ${r.status}`))))
        .then((flow) =>
            fetch(`${API}/api/automation/editor/audit`, {
                method: "POST",
                headers: {
                    "Content-Type": "application/json",
                    Authorization: `Bearer ${TOKEN}`,
                },
                body: JSON.stringify({
                    username,
                    tabs: [{ tab_id: flow.id, label: flow.label || "", disabled: !!flow.disabled }],
                }),
                signal: AbortSignal.timeout(5000),
            })
        )
        .catch((err) => console.log("flow audit failed: " + err));
}

module.exports = {
    uiPort: 1880,
    httpAdminRoot: "/automation/",
    httpNodeRoot: "/automation/hooks/",

    adminAuth: {
        type: "credentials",
        users: [],
        tokens: introspect,
        tokenHeader: "x-intelfeed-automation",
    },

    credentialSecret: process.env.NODE_RED_CREDENTIAL_SECRET,

    externalModules: {
        autoInstall: false,
        palette: { allowInstall: false, allowUpload: false },
        modules: { allowInstall: false },
    },
    functionExternalModules: false,

    // Context persists to /data by default, so a flow's saved state (last
    // snapshot, counters) survives a restart; "memory" is there for scratch.
    contextStorage: {
        default: "file",
        file: { module: "localfilesystem" },
        memory: { module: "memory" },
    },

    editorTheme: {
        projects: { enabled: false },
        // The IntelFeed theme plugin (node-red-intelfeed/theme.js): one
        // scheme, CSS driven by the app theme's injected tokens.
        theme: "intelfeed-theme",
        page: {
            title: "IntelFeed Automation",
        },
        codeEditor: { lib: "monaco", options: { theme: "vs-dark" } },
    },
    diagnostics: { enabled: false },

    logging: {
        console: { level: "info", metrics: false, audit: false },
        intelfeedAudit: {
            level: "info",
            audit: true,
            handler: function () {
                return function (msg) {
                    if (!msg || !msg.event || msg.error) return;
                    const event = String(msg.event);
                    if (event === "flow.add" || event === "flow.update") {
                        reportTab(msg.user && msg.user.username, msg.id);
                        return;
                    }
                    if (event === "flow.remove") {
                        reportRemoved(msg.user && msg.user.username, msg.id);
                        return;
                    }
                    if (event.indexOf("flows.set") !== 0) return;
                    auditUser = (msg.user && msg.user.username) || auditUser;
                    clearTimeout(auditTimer);
                    auditTimer = setTimeout(reportDeploy, 1000);
                };
            },
        },
    },
};
