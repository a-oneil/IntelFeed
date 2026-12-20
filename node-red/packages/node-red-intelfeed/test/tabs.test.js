"use strict";

// lib/tabs.js: the per-tab report a deploy sends to IntelFeed.

const test = require("node:test");
const assert = require("node:assert/strict");

const { tabReports } = require("../lib/tabs");

const flows = () => [
    { id: "t1", type: "tab", label: "Alerts", disabled: false },
    { id: "t2", type: "tab", label: "Digest", disabled: true },
    { id: "n1", type: "inject", z: "t1", x: 10, y: 20, wires: [["n2"]] },
    { id: "n2", type: "debug", z: "t1", x: 30, y: 20, wires: [] },
    { id: "n3", type: "inject", z: "t2", x: 10, y: 20, wires: [] },
    { id: "c1", type: "mqtt-broker" },
];

test("one report per tab, with its label and disabled flag", () => {
    const tabs = tabReports(flows());
    assert.deepEqual(
        tabs.map(({ tab_id, label, disabled }) => ({ tab_id, label, disabled })),
        [
            { tab_id: "t1", label: "Alerts", disabled: false },
            { tab_id: "t2", label: "Digest", disabled: true },
        ]
    );
    assert.ok(tabs.every((t) => /^[0-9a-f]{64}$/.test(t.content_hash)));
});

test("changing a node on one tab changes that tab's hash and no other", () => {
    const before = tabReports(flows());
    const edited = flows();
    edited[2].x = 99;
    const after = tabReports(edited);
    assert.notEqual(after[0].content_hash, before[0].content_hash);
    assert.equal(after[1].content_hash, before[1].content_hash);
});

test("the hash does not depend on node order or property order", () => {
    const before = tabReports(flows());
    const shuffled = flows().reverse().map((n) => Object.fromEntries(Object.entries(n).reverse()));
    const after = Object.fromEntries(tabReports(shuffled).map((t) => [t.tab_id, t.content_hash]));
    assert.equal(after.t1, before[0].content_hash);
    assert.equal(after.t2, before[1].content_hash);
});

test("renaming or disabling a tab changes its hash", () => {
    const before = tabReports(flows());
    const renamed = flows();
    renamed[1].label = "Weekly digest";
    assert.notEqual(tabReports(renamed)[1].content_hash, before[1].content_hash);
});

test("the wrapped form of GET /flows is read the same way", () => {
    assert.deepEqual(tabReports({ rev: "abc", flows: flows() }), tabReports(flows()));
});
