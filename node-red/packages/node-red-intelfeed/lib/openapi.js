/**
 * Turns IntelFeed's OpenAPI document into the list the api node's form
 * picks from. Each operation carries its parameters in three groups (path,
 * query, body), each shaped like a tool's input schema:
 * { properties: { name: { type, description, enum, default } }, required: [] }.
 * The form draws one row per parameter from these.
 */

"use strict";

const METHODS = ["get", "post", "put", "patch", "delete"];

// Follow "$ref": "#/components/schemas/Name" to the schema it names.
function deref(schema, spec) {
    let found = schema;
    for (let hops = 0; found && found.$ref && hops < 5; hops++) {
        const name = String(found.$ref).split("/").pop();
        found = ((spec.components || {}).schemas || {})[name];
    }
    return found || {};
}

/**
 * One parameter's schema, reduced to what a form row needs. An optional
 * field is written as anyOf [type, null]; the row gets the type.
 */
function simplify(schema, spec) {
    const outer = schema || {};
    let s = deref(outer, spec);
    const variants = (s.anyOf || s.oneOf || s.allOf || [])
        .map((v) => deref(v, spec))
        .filter((v) => v.type !== "null");
    if (variants.length === 1) s = { ...variants[0], ...definedOnly(s) };
    const out = { type: s.type || (s.properties ? "object" : "string") };
    const description = outer.description || s.description;
    if (description) out.description = description;
    if (Array.isArray(s.enum)) out.enum = s.enum;
    if (s.default !== undefined && s.default !== null) out.default = s.default;
    return out;
}

// The description and default written beside an anyOf, which belong to the
// field and not to either variant.
function definedOnly(s) {
    const out = {};
    if (s.description) out.description = s.description;
    if (s.default !== undefined) out.default = s.default;
    return out;
}

function emptyGroup() {
    return { properties: {}, required: [] };
}

function operationsFromSpec(spec) {
    const out = [];
    for (const [path, item] of Object.entries((spec && spec.paths) || {})) {
        for (const [method, op] of Object.entries(item || {})) {
            if (!METHODS.includes(method)) continue;
            const groups = { path: emptyGroup(), query: emptyGroup(), body: emptyGroup() };
            for (const raw of [...(item.parameters || []), ...(op.parameters || [])]) {
                const p = deref(raw, spec);
                const group = groups[p.in];
                if (!group || p.in === "body") continue; // header and cookie parameters have no row
                group.properties[p.name] = simplify({ description: p.description, ...p.schema }, spec);
                if (p.required) group.required.push(p.name);
            }
            // Only a JSON object body has named fields. Any other body (a
            // list, an upload) is written in the form's Body field.
            const content = (op.requestBody && op.requestBody.content) || {};
            const bodySchema = content["application/json"] ? deref(content["application/json"].schema, spec) : null;
            if (bodySchema && bodySchema.properties) {
                for (const [name, prop] of Object.entries(bodySchema.properties)) {
                    groups.body.properties[name] = simplify(prop, spec);
                }
                groups.body.required = bodySchema.required || [];
            }
            const verb = method.toUpperCase();
            out.push({
                value: `${verb} ${path}`,
                label: `${verb} ${path}`,
                method: verb,
                path,
                description: op.summary || "",
                category: (op.tags && op.tags[0]) || "other",
                params: groups,
                rawBody: Boolean(op.requestBody) && Object.keys(groups.body.properties).length === 0,
            });
        }
    }
    return out;
}

module.exports = { operationsFromSpec };
