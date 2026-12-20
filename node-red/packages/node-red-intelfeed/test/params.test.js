"use strict";

const test = require("node:test");
const assert = require("node:assert");
const { buildApiRequest, resolveParams, getByPath } = require("../lib/params");

test("msg params walk dotted paths", () => {
    const msg = { entry_id: "abc", event: { payload: { title: "t" } } };
    const out = resolveParams(
        { entry_id: { t: "msg", v: "entry_id" }, title: { t: "msg", v: "event.payload.title" } },
        msg
    );
    assert.deepEqual(out, { entry_id: "abc", title: "t" });
});

test("missing msg paths are left out", () => {
    const out = resolveParams({ entry_id: { t: "msg", v: "entry_id" } }, {});
    assert.deepEqual(out, {});
});

test("literals convert by type", () => {
    const out = resolveParams(
        {
            q: { t: "str", v: "ransomware" },
            limit: { t: "num", v: "25" },
            dry_run: { t: "bool", v: "true" },
            off: { t: "bool", v: "false" },
            tags: { t: "json", v: '["a","b"]' },
        },
        {}
    );
    assert.deepEqual(out, { q: "ransomware", limit: 25, dry_run: true, off: false, tags: ["a", "b"] });
});

test("a boolean with no value is left out, so the tool keeps its default", () => {
    const out = resolveParams(
        { force: { t: "bool", v: "" }, dry_run: { t: "bool" }, quiet: { t: "bool", v: null }, on: { t: "bool", v: true }, off: { t: "bool", v: "false" } },
        {}
    );
    assert.deepEqual(out, { on: true, off: false });
});

test("empty values are left out, bad ones throw", () => {
    assert.deepEqual(resolveParams({ a: { t: "str", v: "" }, b: { t: "num", v: "" }, c: { t: "json", v: "" } }, {}), {});
    assert.throws(() => resolveParams({ n: { t: "num", v: "abc" } }, {}), /not a number/);
    assert.throws(() => resolveParams({ j: { t: "json", v: "{bad" } }, {}), /invalid JSON/);
});

test("getByPath handles null links", () => {
    assert.equal(getByPath({ a: null }, "a.b"), undefined);
    assert.equal(getByPath({ a: { b: 0 } }, "a.b"), 0);
});

test("api request: path parameters fill {name}, URL-encoded", () => {
    const out = buildApiRequest(
        "/api/entries/{entry_id}/notes",
        { path: { entry_id: { t: "msg", v: "entry_id" } } },
        { entry_id: "../admin?x=", payload: { content: "n" } }
    );
    assert.strictEqual(out.path, "/api/entries/..%2Fadmin%3Fx%3D/notes");
    assert.deepStrictEqual(out.body, { content: "n" });
});

test("api request: a path parameter with no value is an error", () => {
    assert.throws(() => buildApiRequest("/api/entries/{entry_id}", { path: {} }, {}), /Path parameter entry_id has no value/);
});

test("api request: {{…}} in the path is not a path parameter", () => {
    assert.strictEqual(buildApiRequest("/api/x/{{left.alone}}", null, {}).path, "/api/x/{{left.alone}}");
});

test("api request: query parameters are appended, a list as a repeated parameter", () => {
    const params = {
        query: {
            limit: { t: "num", v: "5" },
            tag: { t: "json", v: '["a", "b&c"]' },
            unread: { t: "bool", v: "true" },
            sort: { t: "enum", v: "newest" },
            skipped: { t: "str", v: "" },
        },
    };
    assert.strictEqual(buildApiRequest("/api/entries", params, {}).path, "/api/entries?limit=5&tag=a&tag=b%26c&unread=true&sort=newest");
    assert.strictEqual(buildApiRequest("/api/entries?a=1", params, {}).path.startsWith("/api/entries?a=1&limit=5"), true);
});

test("api request: body parameters are set over the Body field's JSON", () => {
    const params = { body: { entry_ids: { t: "msg", v: "entry_ids" }, force: { t: "bool", v: "false" } } };
    const msg = { entry_ids: ["e1", "e2"], payload: "ignored" };
    assert.deepStrictEqual(buildApiRequest("/api/x", params, msg).body, { entry_ids: ["e1", "e2"], force: false });
    assert.deepStrictEqual(buildApiRequest("/api/x", params, msg, { force: true, keep: 1 }).body, {
        force: false,
        keep: 1,
        entry_ids: ["e1", "e2"],
    });
});

test("api request: with no body set, the body is msg.payload", () => {
    assert.deepStrictEqual(buildApiRequest("/api/x", null, { payload: [1] }).body, [1]);
    assert.deepStrictEqual(buildApiRequest("/api/x", null, { payload: [1] }, {}).body, {});
});
