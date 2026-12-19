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
 * Lockdown: palette installs, uploads, projects and diagnostics are off in
 * every mode. In all_users mode the code nodes (function, exec, file, file
 * in, watch) are excluded too — the mode is read once at startup from
 * runtime-config, and the mode watcher (the IntelFeed plugin) exits the
 * process when it changes, so compose restarts into the new mode.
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
                body: JSON.stringify({ username, tabs }),
                signal: AbortSignal.timeout(5000),
            });
        })
        .catch((err) => console.log("deploy audit failed: " + err));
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

    // Filled by start.sh from IntelFeed's runtime-config: in all_users mode
    // the code nodes stay out of the palette.
    nodesExcludes: (process.env.INTELFEED_NODES_EXCLUDES || "")
        .split(",")
        .map((s) => s.trim())
        .filter(Boolean),

    contextStorage: {
        default: { module: "memory" },
        file: { module: "localfilesystem" },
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
                    if (!msg || !msg.event || String(msg.event).indexOf("flows.set") !== 0) return;
                    auditUser = (msg.user && msg.user.username) || auditUser;
                    clearTimeout(auditTimer);
                    auditTimer = setTimeout(reportDeploy, 1000);
                };
            },
        },
    },
};
