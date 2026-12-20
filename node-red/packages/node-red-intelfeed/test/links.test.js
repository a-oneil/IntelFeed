"use strict";

const test = require("node:test");
const assert = require("node:assert");
const { buildLinkRequest, cidrList } = require("../lib/links");

const FILE = "6f1c2d3e-4a5b-4c6d-8e9f-0a1b2c3d4e5f";
const OTHER = "11111111-2222-4333-8444-555555555555";

test("create links msg.file_id over the configured id", () => {
    const req = buildLinkRequest({ action: "create", target: "file", fileId: OTHER }, { file_id: FILE });
    assert.deepEqual(req, { method: "POST", path: "/api/automation/links", json: { file_id: FILE } });
});

test("create falls back to the configured file id", () => {
    const req = buildLinkRequest({ action: "create", fileId: OTHER }, {});
    assert.equal(req.json.file_id, OTHER);
});

test("create refuses a missing or malformed file id", () => {
    assert.throws(() => buildLinkRequest({ action: "create" }, {}), /File id/);
    assert.throws(() => buildLinkRequest({ action: "create" }, { file_id: "../x" }), /not an id/);
});

test("a slot link sends the picked file node's flow and id", () => {
    const req = buildLinkRequest({ action: "create", target: "slot" }, {}, { flowId: "f1", nodeId: "n1" });
    assert.deepEqual(req.json, { flow_id: "f1", node_id: "n1" });
});

test("a slot link with no file node fails", () => {
    assert.throws(() => buildLinkRequest({ action: "create", target: "slot" }, {}, undefined), /file node/);
    assert.throws(
        () => buildLinkRequest({ action: "create", target: "slot" }, {}, { flowId: null, nodeId: "n1" }),
        /file node/
    );
});

test("days, max downloads and CIDRs are sent only when set", () => {
    const bare = buildLinkRequest({ action: "create", days: "", maxDownloads: "", allowedCidrs: "" }, { file_id: FILE });
    assert.deepEqual(bare.json, { file_id: FILE });
    const full = buildLinkRequest(
        { action: "create", days: "30", maxDownloads: "5", allowedCidrs: "203.0.113.0/24, 198.51.100.7" },
        { file_id: FILE }
    );
    assert.deepEqual(full.json, {
        file_id: FILE,
        expires_in_days: 30,
        max_downloads: 5,
        allowed_cidrs: ["203.0.113.0/24", "198.51.100.7"],
    });
});

test("msg overrides days and CIDRs", () => {
    const req = buildLinkRequest(
        { action: "create", days: "30", allowedCidrs: "10.0.0.0/8" },
        { file_id: FILE, expires_in_days: 0, allowed_cidrs: ["192.0.2.1"] }
    );
    assert.equal(req.json.expires_in_days, 0);
    assert.deepEqual(req.json.allowed_cidrs, ["192.0.2.1"]);
});

test("bad numbers are refused", () => {
    assert.throws(() => buildLinkRequest({ action: "create", days: "1.5" }, { file_id: FILE }), /Days/);
    assert.throws(() => buildLinkRequest({ action: "create", days: "-1" }, { file_id: FILE }), /Days/);
    assert.throws(() => buildLinkRequest({ action: "create", maxDownloads: "0" }, { file_id: FILE }), /Max downloads/);
});

test("list builds its query string", () => {
    assert.deepEqual(buildLinkRequest({ action: "list" }, {}), { method: "GET", path: "/api/automation/links" });
    const req = buildLinkRequest({ action: "list", listScope: "file", includeInactive: true }, { file_id: FILE });
    assert.equal(req.path, `/api/automation/links?file_id=${FILE}&include_inactive=true`);
    assert.throws(() => buildLinkRequest({ action: "list", listScope: "file" }, {}), /File id/);
});

test("revoke takes msg.link_id and checks it", () => {
    const req = buildLinkRequest({ action: "revoke", linkId: OTHER }, { link_id: FILE });
    assert.deepEqual(req, { method: "DELETE", path: `/api/automation/links/${FILE}` });
    assert.throws(() => buildLinkRequest({ action: "revoke" }, { link_id: "x/../../tokens" }), /not an id/);
});

test("revoke-all and unknown actions", () => {
    assert.deepEqual(buildLinkRequest({ action: "revoke-all" }, {}), {
        method: "POST",
        path: "/api/automation/links/revoke-all",
    });
    assert.throws(() => buildLinkRequest({ action: "delete" }, {}), /Unknown action/);
});

test("cidrList splits on commas and spaces", () => {
    assert.deepEqual(cidrList(" a, b  c,,"), ["a", "b", "c"]);
    assert.deepEqual(cidrList([" a ", ""]), ["a"]);
    assert.deepEqual(cidrList(undefined), []);
});
