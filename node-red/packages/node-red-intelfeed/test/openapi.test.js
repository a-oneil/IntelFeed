"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");

const { operationsFromSpec } = require("../lib/openapi");

const SPEC = {
    paths: {
        "/api/entries/{entry_id}/notes": {
            post: {
                summary: "Add a note",
                tags: ["entries"],
                parameters: [
                    { name: "entry_id", in: "path", required: true, schema: { type: "string", format: "uuid" } },
                    { name: "x-trace", in: "header", schema: { type: "string" } },
                ],
                requestBody: { content: { "application/json": { schema: { $ref: "#/components/schemas/NoteCreate" } } } },
            },
        },
        "/api/entries": {
            get: {
                tags: ["entries"],
                parameters: [
                    { name: "limit", in: "query", schema: { type: "integer", default: 50 }, description: "Page size" },
                    { name: "sort", in: "query", schema: { $ref: "#/components/schemas/Sort" } },
                ],
            },
        },
        "/api/entries/bulk-read": {
            post: { requestBody: { content: { "application/json": { schema: { type: "array", items: { type: "string" } } } } } },
        },
    },
    components: {
        schemas: {
            NoteCreate: {
                type: "object",
                required: ["content"],
                properties: {
                    content: { type: "string", description: "The note text" },
                    pinned: { anyOf: [{ type: "boolean" }, { type: "null" }], default: false, description: "Pin it" },
                    tags: { type: "array", items: { type: "string" } },
                },
            },
            Sort: { type: "string", enum: ["newest", "oldest"] },
        },
    },
};

const ops = Object.fromEntries(operationsFromSpec(SPEC).map((o) => [o.value, o]));

test("an operation lists its path parameters and body fields", () => {
    const op = ops["POST /api/entries/{entry_id}/notes"];
    assert.equal(op.method, "POST");
    assert.equal(op.path, "/api/entries/{entry_id}/notes");
    assert.equal(op.description, "Add a note");
    assert.equal(op.category, "entries");
    assert.deepEqual(op.params.path, { properties: { entry_id: { type: "string" } }, required: ["entry_id"] });
    assert.deepEqual(op.params.body.required, ["content"]);
    assert.deepEqual(op.params.body.properties.content, { type: "string", description: "The note text" });
    assert.equal(op.rawBody, false);
});

test("an optional field takes the type beside null, and keeps its description and default", () => {
    const pinned = ops["POST /api/entries/{entry_id}/notes"].params.body.properties.pinned;
    assert.deepEqual(pinned, { type: "boolean", description: "Pin it", default: false });
});

test("query parameters carry their description, default and listed values", () => {
    const query = ops["GET /api/entries"].params.query.properties;
    assert.deepEqual(query.limit, { type: "integer", description: "Page size", default: 50 });
    assert.deepEqual(query.sort, { type: "string", enum: ["newest", "oldest"] });
});

test("header parameters get no row", () => {
    const op = ops["POST /api/entries/{entry_id}/notes"];
    assert.equal("x-trace" in op.params.path.properties, false);
    assert.equal("x-trace" in op.params.query.properties, false);
});

test("a body that is not an object of named fields is left to the Body field", () => {
    const op = ops["POST /api/entries/bulk-read"];
    assert.deepEqual(op.params.body.properties, {});
    assert.equal(op.rawBody, true);
    assert.equal(op.category, "other");
});

test("an empty document gives an empty list", () => {
    assert.deepEqual(operationsFromSpec({}), []);
});
