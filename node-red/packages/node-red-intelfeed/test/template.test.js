"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");
const { render, renderJson } = require("../lib/template");

test("template render walks paths and renders missing as empty", () => {
    assert.equal(render("{{entry.title}} ({{entry.feed.title}})", { entry: { title: "T", feed: { title: "F" } } }), "T (F)");
    assert.equal(render("x{{nope.deep}}y", {}), "xy");
});

test("render can encode each value it puts in", () => {
    assert.equal(render("/api/entries/{{id}}/x", { id: "a/../b?c=1" }, encodeURIComponent), "/api/entries/a%2F..%2Fb%3Fc%3D1/x");
});

test("renderJson fills strings after parsing, so a value cannot change the structure", () => {
    const hostile = 'x", "force": true, "y": "';
    assert.deepEqual(renderJson('{"title": "{{entry.title}}", "note": "About {{entry.title}}"}', { entry: { title: hostile } }), {
        title: hostile,
        note: "About " + hostile,
    });
});

test("renderJson gives a lone placeholder the value's own type", () => {
    const msg = { entry_ids: ["a", "b"], n: 5, flag: false };
    assert.deepEqual(renderJson('{"ids": "{{entry_ids}}", "limit": "{{n}}", "on": "{{flag}}", "gone": "{{nope}}"}', msg), {
        ids: ["a", "b"],
        limit: 5,
        on: false,
        gone: "",
    });
    assert.deepEqual(renderJson('[{"deep": ["{{n}}", "n is {{n}}"]}]', msg), [{ deep: [5, "n is 5"] }]);
});

test("renderJson refuses a placeholder outside a string", () => {
    assert.throws(() => renderJson('{"limit": {{n}}}', { n: 5 }), /inside quotes/);
});
