/**
 * The tool and api nodes' per-parameter config. Each parameter is saved as
 * { t, v }, where t is "msg" (a dotted path into the message), "str",
 * "enum" (one of the parameter's listed values, sent as a string), "num",
 * "bool" or "json". Values are resolved per message, and empty ones are
 * left out, so the call carries only what was set. A boolean with no value
 * is left out too: IntelFeed then uses its own default.
 *
 * The tool node saves one flat map of parameters. The api node saves three,
 * { path, query, body }, and buildApiRequest() turns them into the request.
 */

"use strict";

function getByPath(obj, path) {
    let value = obj;
    for (const part of String(path).split(".")) {
        if (value === null || value === undefined) return undefined;
        value = value[part];
    }
    return value;
}

function resolveParams(params, msg) {
    const out = {};
    for (const [name, spec] of Object.entries(params || {})) {
        if (!spec || typeof spec !== "object") continue;
        const t = spec.t || "str";
        const v = spec.v;
        let value;
        if (t === "msg") {
            value = getByPath(msg, v);
        } else if (t === "num") {
            value = v === "" || v === null || v === undefined ? undefined : Number(v);
            if (Number.isNaN(value)) throw new Error(`Parameter ${name}: "${v}" is not a number`);
        } else if (t === "bool") {
            if (v === "" || v === null || v === undefined) continue;
            value = v === true || v === "true";
        } else if (t === "json") {
            if (v === "" || v === null || v === undefined) continue;
            try {
                value = JSON.parse(v);
            } catch {
                throw new Error(`Parameter ${name}: invalid JSON`);
            }
        } else {
            value = v;
        }
        if (value === undefined || value === null || value === "") continue;
        out[name] = value;
    }
    return out;
}

// {name} in an OpenAPI path, but not the {{name}} of a message template.
const PATH_PARAM = /(?<!\{)\{(\w+)\}(?!\})/g;

/**
 * The api node's request: the path with its {name} segments and query
 * string filled from the form's parameters, and the JSON body.
 *
 * `path` is the node's path with any {{…}} already filled. `baseBody` is
 * the node's Body field, parsed, or undefined when the field is empty. The
 * form's body parameters are set over it. With neither, the body is
 * msg.payload.
 */
function buildApiRequest(path, params, msg, baseBody) {
    const groups = params || {};
    const pathValues = resolveParams(groups.path, msg);
    let url = String(path).replace(PATH_PARAM, (_m, name) => {
        if (!(name in pathValues)) throw new Error(`Path parameter ${name} has no value`);
        return encodeURIComponent(String(pathValues[name]));
    });

    const query = new URLSearchParams();
    for (const [name, value] of Object.entries(resolveParams(groups.query, msg))) {
        // A list is sent as a repeated parameter: ?tag=a&tag=b.
        for (const item of Array.isArray(value) ? value : [value]) {
            query.append(name, typeof item === "object" ? JSON.stringify(item) : String(item));
        }
    }
    if (query.size) url += (url.includes("?") ? "&" : "?") + query.toString();

    const bodyValues = resolveParams(groups.body, msg);
    let body = baseBody;
    if (Object.keys(bodyValues).length) {
        const base = baseBody && typeof baseBody === "object" && !Array.isArray(baseBody) ? baseBody : {};
        body = { ...base, ...bodyValues };
    }
    return { path: url, body: body === undefined ? msg.payload : body };
}

module.exports = { resolveParams, getByPath, buildApiRequest };
