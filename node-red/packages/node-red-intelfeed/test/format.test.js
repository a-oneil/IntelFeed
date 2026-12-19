"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");
const {
    buildPayloads,
    splitForDiscord,
    markdownToMrkdwn,
    slackBlocksFromText,
    discordEmbedMessages,
} = require("../lib/format");
const { render } = require("../lib/template");
const { refusedPath } = require("../lib/client");

test("markdownToMrkdwn converts links, bold, bullets; keeps fences", () => {
    const md = "**Alert** from [IntelFeed](https://example.com)\n- first\n```\n**raw**\n```";
    const out = markdownToMrkdwn(md);
    assert.match(out, /\*Alert\*/);
    assert.match(out, /<https:\/\/example\.com\|IntelFeed>/);
    assert.match(out, /\u2022 first/);
    assert.match(out, /\*\*raw\*\*/); // fenced content untouched
});

test("slack blocks: headings become header blocks, --- becomes divider", () => {
    const blocks = slackBlocksFromText("# Morning briefing\nbody text\n---\nmore");
    assert.deepEqual(
        blocks.map((b) => b.type),
        ["header", "section", "divider", "section"]
    );
    assert.equal(blocks[0].text.text, "Morning briefing");
});

test("splitForDiscord breaks on paragraph boundaries and loses nothing", () => {
    const para = "x".repeat(1500);
    const text = [para, para, para, para].join("\n\n");
    const chunks = splitForDiscord(text, 4000);
    assert.ok(chunks.length >= 2);
    assert.ok(chunks.every((c) => c.length <= 4000));
    assert.equal(chunks.join("").replace(/\s/g, "").length, text.replace(/\s/g, "").length);
});

test("discord messages cap embeds and combined size", () => {
    const text = Array.from({ length: 30 }, (_, i) => `## Part ${i}\n` + "y".repeat(900)).join("\n\n");
    const messages = discordEmbedMessages(text, "IntelFeed");
    assert.ok(messages.length > 1);
    for (const m of messages) {
        assert.ok(m.embeds.length <= 10);
        const total = m.embeds.reduce((n, e) => n + e.description.length, 0);
        assert.ok(total <= 5500);
    }
});

test("buildPayloads slack: fallback text, linked title, 48-block message cap", () => {
    const long = Array.from({ length: 120 }, (_, i) => `# H${i}\nline`).join("\n");
    const payloads = buildPayloads({
        platform: "slack",
        title: "Briefing",
        link: "https://feed.example/x",
        message: long,
        username: "IntelFeed",
        channel: "intel",
    });
    assert.ok(payloads.length > 1);
    assert.equal(payloads[0].channel, "#intel");
    assert.match(payloads[0].blocks[0].text.text, /<https:\/\/feed\.example\/x\|Briefing>/);
    assert.ok(payloads.every((p) => p.blocks.length <= 48));
    assert.match(payloads[1].text, /continued/);
});

test("buildPayloads json carries entries", () => {
    const [payload] = buildPayloads({
        platform: "json",
        message: "hello",
        entries: [{ id: "1", title: "A", url: "http://a" }],
    });
    assert.equal(payload.message, "hello");
    assert.equal(payload.entries.length, 1);
});

test("template render walks paths and renders missing as empty", () => {
    assert.equal(render("{{entry.title}} ({{entry.feed.title}})", { entry: { title: "T", feed: { title: "F" } } }), "T (F)");
    assert.equal(render("x{{nope.deep}}y", {}), "xy");
});

test("api client refuses credential routes", () => {
    assert.ok(refusedPath("/api/auth/login"));
    assert.ok(refusedPath("/api/tokens"));
    assert.ok(refusedPath("/api/tokens/123"));
    assert.ok(refusedPath("/api/automation/editor/session"));
    assert.ok(!refusedPath("/api/entries"));
    assert.ok(!refusedPath("/api/automation/files"));
});
