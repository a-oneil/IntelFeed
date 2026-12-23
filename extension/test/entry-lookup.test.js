import assert from "node:assert/strict";
import { beforeEach, test } from "node:test";

// A stand-in for chrome.storage.local, enough for lib/store.js.
let data;
globalThis.chrome = {
  storage: {
    local: {
      get: async (keys) => Object.fromEntries(keys.filter((k) => k in data).map((k) => [k, data[k]])),
      set: async (patch) => Object.assign(data, patch),
      remove: async (keys) => keys.forEach((k) => delete data[k]),
    },
  },
};

const { fetchEntryByUrl, GET_ONLY_MAX_AGE, siteAllowed, siteOf } = await import("../src/lib/entry-lookup.js");

const PAGE = "https://vendor.example/post?session=s3cret";
const ENTRY = { id: "e1", title: "Post" };
const NOT_FOUND = [404, { error: { code: "not_found", message: "No entry for this URL" } }];

let calls;
function serve(routes) {
  calls = [];
  globalThis.fetch = async (url, init = {}) => {
    const u = new URL(url);
    const call = { method: init.method || "GET", path: u.pathname, search: u.search, body: init.body && JSON.parse(init.body) };
    calls.push(call);
    const [status, body] = routes(call);
    return new Response(JSON.stringify(body), { status });
  };
}

beforeEach(() => {
  data = { server: "https://s", access: "a", refresh: "r" };
});

test("the page address goes in the body of a POST, not the query string", async () => {
  serve(() => [200, ENTRY]);
  assert.deepEqual(await fetchEntryByUrl(PAGE), ENTRY);
  assert.deepEqual(calls, [{ method: "POST", path: "/api/entries/ingest/lookup", search: "", body: { url: PAGE } }]);
});

test("a page the server does not hold is null, with no GET and nothing remembered", async () => {
  serve(() => NOT_FOUND);
  assert.equal(await fetchEntryByUrl(PAGE), null);
  assert.equal(calls.length, 1);
  assert.equal(data.lookupGetOnly, undefined);
});

for (const [name, refusal] of [
  ["405", [405, { detail: "Method Not Allowed" }]],
  ["404 for the route", [404, { detail: "Not Found" }]],
]) {
  test(`an older server (${name}) is asked with GET once, then only with GET`, async () => {
    serve((call) => (call.method === "POST" ? refusal : [200, ENTRY]));
    assert.deepEqual(await fetchEntryByUrl(PAGE), ENTRY);
    assert.deepEqual(
      calls.map((c) => c.method),
      ["POST", "GET"],
    );
    assert.equal(new URLSearchParams(calls[1].search).get("url"), PAGE);
    assert.equal(data.lookupGetOnly.server, "https://s");

    serve((call) => (call.method === "POST" ? refusal : NOT_FOUND));
    assert.equal(await fetchEntryByUrl(PAGE), null);
    assert.deepEqual(
      calls.map((c) => c.method),
      ["GET"],
    );
  });
}

test("what was learned about one server does not apply to another, and expires", async () => {
  data.lookupGetOnly = { server: "https://old", at: Date.now() };
  serve(() => [200, ENTRY]);
  await fetchEntryByUrl(PAGE);
  assert.equal(calls[0].method, "POST");

  data.lookupGetOnly = { server: "https://s", at: Date.now() - GET_ONLY_MAX_AGE - 1000 };
  serve(() => [200, ENTRY]);
  await fetchEntryByUrl(PAGE);
  assert.equal(calls[0].method, "POST");
});

test("other failures are not mistaken for an older server", async () => {
  serve(() => [500, { error: { code: "internal", message: "boom" } }]);
  await assert.rejects(fetchEntryByUrl(PAGE), (err) => err.status === 500);
  assert.equal(calls.length, 1);
  assert.equal(data.lookupGetOnly, undefined);
});

test("a site turned off in the popup is not allowed", () => {
  assert.equal(siteOf("https://intranet.example/a?b=1"), "intranet.example");
  assert.equal(siteOf("not a url"), "");
  assert.equal(siteAllowed(["intranet.example"], "https://intranet.example/wiki"), false);
  assert.equal(siteAllowed(["intranet.example"], "https://vendor.example/post"), true);
  assert.equal(siteAllowed(undefined, "https://vendor.example/post"), true);
});
