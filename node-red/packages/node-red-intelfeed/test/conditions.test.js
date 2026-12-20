"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");
const { evaluate } = require("../lib/conditions");

const FACTS = {
    entry_id: "e1",
    feed: { id: "f1", category_id: "c1", type: "rss", title: "Feed" },
    title: "LockBit returns with new ransomware build",
    content_text: "The group deployed CVE-2026-1234 against healthcare targets.",
    summary: "",
    author: "Jane Doe",
    priority_score: 6.5,
    has_note: false,
    is_read: false,
    is_starred: true,
    is_bookmarked: false,
    signals: [{ type: "resurgence", score: 1.2 }],
    cves: [{ id: "CVE-2026-1234", cvss: 9.8, kev: true, epss: 0.92 }],
    observables: [
        { kind: "ipv4", value: "203.0.113.5", role: "c2", source: "ai", confidence: 0.8, infra_tag: null, denied: false },
        { kind: "domain", value: "cdn.example.com", role: null, source: "feed", confidence: 0.9, infra_tag: "cdn", denied: false },
    ],
    entities: { threat_actor: [{ id: "a1", name: "LockBit" }] },
    tags: ["ransomware"],
    watched_entities: ["a1"],
};

test("empty conditions match", () => {
    assert.equal(evaluate({}, FACTS).matched, true);
    assert.equal(evaluate({ operator: "AND", conditions: [] }, FACTS).matched, true);
});

test("content_contains: plain and regex, case-insensitive", () => {
    assert.ok(evaluate({ type: "content_contains", config: { pattern: "RANSOMWARE" } }, FACTS).matched);
    assert.ok(evaluate({ type: "content_contains", config: { pattern: "lock.?bit", is_regex: true } }, FACTS).matched);
    assert.ok(!evaluate({ type: "content_contains", config: { pattern: "quantum" } }, FACTS).matched);
    assert.ok(evaluate({ type: "content_contains", config: { pattern: "" } }, FACTS).matched);
});

test("severity_above uses min_cvss then threshold", () => {
    assert.ok(evaluate({ type: "severity_above", config: { min_cvss: 9 } }, FACTS).matched);
    assert.ok(!evaluate({ type: "severity_above", config: { min_cvss: 9.9 } }, FACTS).matched);
    assert.ok(evaluate({ type: "severity_above", config: { threshold: 7 } }, FACTS).matched);
});

test("feed, author, tag, type matches", () => {
    assert.ok(evaluate({ type: "feed_matches", config: { feed_ids: ["f1"] } }, FACTS).matched);
    assert.ok(evaluate({ type: "feed_matches", config: { category_ids: ["c1"] } }, FACTS).matched);
    assert.ok(!evaluate({ type: "feed_matches", config: { feed_ids: ["other"] } }, FACTS).matched);
    assert.ok(evaluate({ type: "author_matches", config: { authors: ["jane"] } }, FACTS).matched);
    assert.ok(evaluate({ type: "tag_matches", config: { tags: ["Ransomware"] } }, FACTS).matched);
    assert.ok(evaluate({ type: "feed_type_matches", config: { types: ["rss"] } }, FACTS).matched);
});

test("state, score, signal, watchlist", () => {
    assert.ok(!evaluate({ type: "is_read", config: {} }, FACTS).matched);
    assert.ok(evaluate({ type: "is_starred", config: {} }, FACTS).matched);
    assert.ok(evaluate({ type: "priority_score_above", config: { min: 5 } }, FACTS).matched);
    assert.ok(!evaluate({ type: "priority_score_above", config: { min: 8 } }, FACTS).matched);
    assert.ok(evaluate({ type: "has_signal", config: { types: ["resurgence"] } }, FACTS).matched);
    assert.ok(!evaluate({ type: "has_signal", config: { types: ["scoop"] } }, FACTS).matched);
    assert.ok(evaluate({ type: "entity_watchlisted", config: {} }, FACTS).matched);
});

test("has_observable: default sources exclude feed, infra-tagged excluded", () => {
    assert.ok(evaluate({ type: "has_observable", config: { kinds: ["ipv4"] } }, FACTS).matched);
    // The domain row's source is "feed" and it carries an infra tag: both rules keep it out.
    assert.ok(!evaluate({ type: "has_observable", config: { kinds: ["domain"] } }, FACTS).matched);
    assert.ok(
        evaluate(
            { type: "has_observable", config: { kinds: ["domain"], sources: "feed", exclude_infra_tagged: "false" } },
            FACTS
        ).matched
    );
    assert.ok(!evaluate({ type: "has_observable", config: { min_confidence: 0.95 } }, FACTS).matched);
});

test("groups: AND short-circuits on the failing condition, OR on the passing one", () => {
    const tree = {
        operator: "AND",
        conditions: [
            { type: "severity_above", config: { min_cvss: 7 } },
            { type: "content_contains", config: { pattern: "nothing-here" } },
        ],
    };
    const result = evaluate(tree, FACTS);
    assert.equal(result.matched, false);
    assert.equal(result.decided, "content_contains");

    const orTree = { operator: "OR", conditions: tree.conditions };
    const orResult = evaluate(orTree, FACTS);
    assert.equal(orResult.matched, true);
    assert.equal(orResult.decided, "severity_above");
});

test("unknown types and broken configs throw instead of counting as no-match", () => {
    assert.throws(() => evaluate({ type: "no_such_condition", config: {} }, FACTS));
    assert.throws(() => evaluate({ type: "priority_score_above", config: { min: "not-a-number" } }, FACTS));
});

test("a name inherited from Object is not a condition type", () => {
    for (const type of ["constructor", "toString", "hasOwnProperty", "__proto__"]) {
        assert.throws(() => evaluate({ type, config: {} }, FACTS), /Unknown condition type/, type);
    }
});

test("is_bookmarked follows the owner's flag and the value switch", () => {
    assert.equal(evaluate({ type: "is_bookmarked", config: {} }, { is_bookmarked: true }).matched, true);
    assert.equal(evaluate({ type: "is_bookmarked", config: {} }, { is_bookmarked: false }).matched, false);
    assert.equal(evaluate({ type: "is_bookmarked", config: { value: false } }, { is_bookmarked: false }).matched, true);
});

test("has_note answers from the facts flag", () => {
    assert.equal(evaluate({ type: "has_note", config: {} }, { has_note: true }).matched, true);
    assert.equal(evaluate({ type: "has_note", config: {} }, { has_note: false }).matched, false);
});
