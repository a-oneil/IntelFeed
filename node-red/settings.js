/**
 * IntelFeed's Node-RED settings. Baked into the image (the container starts
 * with `-s` pointing here), so nothing under /data can weaken it.
 *
 * Identity: the editor has no login of its own. Every admin request carries
 * X-IntelFeed-Automation (the proxy copies it from the if_nr cookie, or a
 * caller sends an IntelFeed token directly), and introspect() asks
 * IntelFeed who that is and what they may do. A change to Flow Editor Access
 * (Settings > Users) or a revoked account takes effect within
 * INTROSPECT_CACHE_MS. While IntelFeed
 * is not answering, a user it accepted in the last UNANSWERED_GRACE_MS stays
 * signed in.
 *
 * A request that changes anything is checked before its body is read
 * (refuseBeforeBody), so a caller with no login cannot make Node-RED
 * buffer a large body.
 *
 * Palette: everyone allowed into the editor can install, upload and remove
 * node packages under Manage palette. They go into /data/node_modules, so
 * they survive a restart and an image rebuild. npm's settings are baked
 * into the image (npmrc), so no release under 7 days old is installed.
 *
 * Lockdown: projects and diagnostics are off, and flow-built HTTP
 * endpoints answer only inside the container.
 */

"use strict";

// The node package is installed beside this file in the image; in the
// repository it sits under packages/.
function packageModule(name) {
    try {
        return require(`node-red-intelfeed/lib/${name}`);
    } catch {
        return require(`./packages/node-red-intelfeed/lib/${name}`);
    }
}
const { tabReports } = packageModule("tabs");

const API = process.env.INTELFEED_API_URL || "http://frontend";
const TOKEN = process.env.INTELFEED_TOKEN || "";

const INTROSPECT_CACHE_MS = 30 * 1000;
const UNANSWERED_GRACE_MS = 5 * 60 * 1000;
// The most accepted editor credentials kept in `known`.
const KNOWN_MAX = 512;
// The most refused editor credentials kept in `refused`.
const REFUSED_MAX = 4096;
// Answers are kept apart so that made-up tokens can never push a signed-in
// user's answer out: `known` holds tokens that were given access, `refused`
// those that were not. Both are oldest first.
const known = new Map(); // token -> { at, user }
const refused = new Map(); // token -> time of the answer

// An editor session id, a personal access token or a session JWT: URL-safe
// text of at least 20 characters. Anything else is refused without a lookup.
const TOKEN_SHAPE = /^[A-Za-z0-9._-]{20,4096}$/;

// At most this many lookups of tokens that have never been given access
// reach IntelFeed per second. Past it such a token is refused without a
// lookup, so a flood of made-up tokens cannot load the api. A token that
// was given access before is re-checked outside this limit, so the flood
// cannot sign anyone out either.
const NEW_TOKEN_LOOKUPS_PER_SECOND = 20;
const lookups = { second: 0, count: 0 };
const inFlight = new Map(); // token -> the lookup already running for it

function logError(what, err) {
    console.error(`[intelfeed] ${what} failed: ${(err && err.message) || err}`);
}

// Insert at the newest end of an oldest-first map, dropping the oldest past `max`.
function remember(map, key, value, max) {
    map.delete(key);
    map.set(key, value);
    if (map.size > max) map.delete(map.keys().next().value);
}

function introspect(token) {
    if (typeof token !== "string" || !TOKEN_SHAPE.test(token)) return Promise.resolve(null);
    const now = Date.now();
    const hit = known.get(token);
    if (hit && now - hit.at < INTROSPECT_CACHE_MS) return Promise.resolve(hit.user);
    const refusedAt = refused.get(token);
    if (refusedAt !== undefined && now - refusedAt < INTROSPECT_CACHE_MS) return Promise.resolve(null);
    // Requests that arrive together with the same token share one lookup.
    if (inFlight.has(token)) return inFlight.get(token);
    if (!hit) {
        const second = Math.floor(now / 1000);
        if (lookups.second !== second) {
            lookups.second = second;
            lookups.count = 0;
        }
        if (lookups.count >= NEW_TOKEN_LOOKUPS_PER_SECOND) {
            return Promise.resolve(null); // not remembered: the next request may look it up
        }
        lookups.count += 1;
    }
    const lookup = lookUp(token).finally(() => inFlight.delete(token));
    inFlight.set(token, lookup);
    return lookup;
}

async function lookUp(token) {
    let resp = null;
    try {
        resp = await fetch(`${API}/api/automation/editor/introspect`, {
            method: "POST",
            headers: {
                "Content-Type": "application/json",
                Authorization: `Bearer ${TOKEN}`,
            },
            body: JSON.stringify({ token }),
            signal: AbortSignal.timeout(5000),
        });
    } catch (err) {
        logError("introspect", err);
    }
    // 401, 403 and 404 are IntelFeed saying no. Anything else that is not a
    // success (no answer, a 429, a 5xx while the api restarts) says nothing
    // about the token.
    const saidNo = resp !== null && [401, 403, 404].includes(resp.status);
    if (resp === null || (!resp.ok && !saidNo)) {
        if (resp !== null) logError("introspect", `HTTP ${resp.status}`);
        return recentlyKnown(token);
    }
    let user = null;
    if (resp.ok) {
        const body = await resp.json().catch(() => null);
        // No username or no permissions in the answer means no access.
        if (body && body.username && body.permissions) {
            user = { username: body.username, permissions: body.permissions };
        }
    }
    if (user) {
        refused.delete(token);
        remember(known, token, { at: Date.now(), user }, KNOWN_MAX);
    } else {
        known.delete(token);
        remember(refused, token, Date.now(), REFUSED_MAX);
    }
    return user;
}

// IntelFeed gave no usable answer: keep a user it accepted recently, and
// remember nothing, so the next request asks again.
function recentlyKnown(token) {
    const hit = known.get(token);
    return hit && Date.now() - hit.at < UNANSWERED_GRACE_MS ? hit.user : null;
}

// Each deploy sends one report to IntelFeed: who saved, and the tabs as
// they are after it. Node-RED's audit event carries only the user, and a
// deploy saves every tab, so this reads the flows back from the runtime's
// own admin API and sends each tab's id, label, disabled flag and a hash
// of its contents. IntelFeed makes the user the owner of the tabs whose
// hash changed. Node contents and credentials are never sent.
let auditTimer = null;
let auditUser = null;

function reportDeploy() {
    const username = auditUser;
    auditUser = null;
    if (!username) return;
    const base = `http://127.0.0.1:${module.exports.uiPort}${module.exports.httpAdminRoot}`;
    fetch(`${base}flows`, { headers: { "x-intelfeed-automation": TOKEN }, signal: AbortSignal.timeout(5000) })
        .then((r) => r.json())
        .then((flows) => {
            const tabs = tabReports(flows);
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
        .catch((err) => logError("deploy audit", err));
}

// A tab deleted through the admin API's /flow route: report that one tab
// as removed.
function reportRemoved(username, tabId) {
    if (!tabId) return;
    fetch(`${API}/api/automation/editor/audit`, {
        method: "POST",
        headers: { "Content-Type": "application/json", Authorization: `Bearer ${TOKEN}` },
        body: JSON.stringify({ username: username || null, tabs: [], removed: [tabId] }),
        signal: AbortSignal.timeout(5000),
    }).catch((err) => logError("flow audit", err));
}

// A tab added or changed through the admin API's /flow routes (Templates'
// Add, the system flows installer): report that one tab only, so the
// report says nothing about the other tabs.
function reportTab(username, tabId) {
    if (!username || !tabId) return;
    const base = `http://127.0.0.1:${module.exports.uiPort}${module.exports.httpAdminRoot}`;
    // The whole flow set, not /flow/:id: the hash has to be made from the
    // same shape a deploy's report uses, or the next deploy would see this
    // tab as changed.
    fetch(`${base}flows`, { headers: { "x-intelfeed-automation": TOKEN }, signal: AbortSignal.timeout(5000) })
        .then((r) => (r.ok ? r.json() : Promise.reject(new Error(`HTTP ${r.status}`))))
        .then((flows) => {
            const tab = tabReports(flows).find((t) => t.tab_id === tabId);
            if (!tab) return null;
            return fetch(`${API}/api/automation/editor/audit`, {
                method: "POST",
                headers: {
                    "Content-Type": "application/json",
                    Authorization: `Bearer ${TOKEN}`,
                },
                body: JSON.stringify({ username, tabs: [tab] }),
                signal: AbortSignal.timeout(5000),
            });
        })
        .catch((err) => logError("flow audit", err));
}

// The proxy (nginx, or Vite in dev) sets X-Real-IP or X-Forwarded-Host on
// every request it forwards, and a client cannot remove them.
function cameThroughProxy(req) {
    return req.headers["x-real-ip"] !== undefined || req.headers["x-forwarded-host"] !== undefined;
}

function internalOnly(req, res, next) {
    if (cameThroughProxy(req)) {
        res.status(404).end();
        return;
    }
    next();
}

// Runs ahead of Node-RED's body parser. A request that sends a body must
// carry a token IntelFeed accepts, or it is answered 401 and its connection
// closed with the body unread. Without this, Node-RED parses up to
// apiMaxLength of JSON before it looks at the login.
const BODYLESS = new Set(["GET", "HEAD", "OPTIONS"]);

function refuseBeforeBody(req, res, next) {
    if (BODYLESS.has(req.method)) return next();
    // Flow-built endpoints share this app. They answer only inside the
    // container (internalOnly), which is where a body may be read.
    if (/^\/hooks(\/|$)/i.test(req.path)) return internalOnly(req, res, next);
    introspect(req.headers["x-intelfeed-automation"]).then(
        (user) => {
            if (user) return next();
            res.set("Connection", "close");
            res.status(401).end();
        },
        () => {
            res.set("Connection", "close");
            res.status(401).end();
        }
    );
}

module.exports = {
    uiPort: 1880,
    httpAdminRoot: "/automation/",
    httpNodeRoot: "/automation/hooks/",

    // Endpoints a flow builds (http in and websocket nodes) have no login,
    // so they answer only requests that did not come through a proxy, such
    // as the healthcheck made inside the container. (The dev stack also
    // publishes port 1880 on the host's loopback address, so a request from
    // the dev machine itself is answered too.) The proxy refuses /automation/hooks itself; these are
    // the second check. httpNodeAuth covers every route under
    // httpNodeRoot, httpNodeMiddleware the http in nodes again, and
    // webSocketNodeVerifyClient the websocket nodes.
    httpNodeAuth: internalOnly,
    httpNodeMiddleware: internalOnly,
    webSocketNodeVerifyClient: (info) => !cameThroughProxy(info.req),

    httpAdminMiddleware: refuseBeforeBody,

    adminAuth: {
        type: "credentials",
        users: [],
        tokens: introspect,
        tokenHeader: "x-intelfeed-automation",
    },

    credentialSecret: process.env.NODE_RED_CREDENTIAL_SECRET,

    // A deploy sends every flow in one request. The proxy allows the same
    // size (frontend/nginx.conf).
    apiMaxLength: "16mb",

    // Manage palette can install, upload and remove packages. A flow that
    // needs a missing package is not installed automatically (autoInstall):
    // someone installs it from the palette first. Function nodes cannot
    // require npm modules of their own (modules, functionExternalModules).
    externalModules: {
        autoInstall: false,
        palette: { allowInstall: true, allowUpload: true },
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
        // The IntelFeed theme plugin (node-red-intelfeed/theme.js): styled
        // from the app theme's tokens, light or dark to match it. Monaco
        // has no fixed theme here so it follows the scheme.
        theme: "intelfeed-theme",
        page: {
            title: "IntelFeed Automation",
        },
        codeEditor: { lib: "monaco" },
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
