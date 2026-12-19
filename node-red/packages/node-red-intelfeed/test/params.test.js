"use strict";

const test = require("node:test");
const assert = require("node:assert");
const { resolveParams, getByPath } = require("../lib/params");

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

test("empty values are left out, bad ones throw", () => {
    assert.deepEqual(resolveParams({ a: { t: "str", v: "" }, b: { t: "num", v: "" }, c: { t: "json", v: "" } }, {}), {});
    assert.throws(() => resolveParams({ n: { t: "num", v: "abc" } }, {}), /not a number/);
    assert.throws(() => resolveParams({ j: { t: "json", v: "{bad" } }, {}), /invalid JSON/);
});

test("getByPath handles null links", () => {
    assert.equal(getByPath({ a: null }, "a.b"), undefined);
    assert.equal(getByPath({ a: { b: 0 } }, "a.b"), 0);
});
