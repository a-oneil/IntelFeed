"use strict";

// The python node's runner, against the host's python3. Skipped when the
// machine running the tests has none (the Node-RED image always has it).

const test = require("node:test");
const assert = require("node:assert/strict");
const { spawnSync } = require("node:child_process");
const { runPython, toJson, merge } = require("../lib/python");

const hasPython = spawnSync(process.env.INTELFEED_PYTHON || "python3", ["--version"]).status === 0;
const py = hasPython ? test : test.skip;

test("toJson leaves out _msgid, binary and circular values", () => {
    const loop = { a: 1 };
    loop.self = loop;
    const out = toJson({ _msgid: "m1", payload: "x", buf: Buffer.from("hi"), loop, fn: () => 1, n: 2 });
    assert.deepEqual(out, { payload: "x", loop: { a: 1 }, n: 2 });
});

test("merge keeps what Python never saw and drops what it deleted", () => {
    const buf = Buffer.from("hi");
    const original = { _msgid: "m1", payload: "x", topic: "t", buf };
    const sent = toJson(original);
    const out = merge(original, sent, { payload: "y", extra: 1 });
    assert.deepEqual(out, { _msgid: "m1", payload: "y", extra: 1, buf });
});

py("runs the code on the message and returns the new message", async () => {
    const event = { id: "e1", depth: 2 };
    const { msg, logs } = await runPython({
        code: 'import re\nprint("seen", len(msg["payload"]))\nmsg["payload"] = re.findall(r"CVE-\\d{4}-\\d+", msg["payload"])\nreturn msg',
        msg: { _msgid: "m1", payload: "CVE-2026-1234 and CVE-2025-9", event },
    });
    assert.deepEqual(msg.payload, ["CVE-2026-1234", "CVE-2025-9"]);
    assert.equal(msg._msgid, "m1");
    assert.deepEqual(msg.event, event, "the event (loop depth) survives");
    assert.equal(logs, "seen 28\n");
});

py("return None sends nothing", async () => {
    const { msg } = await runPython({ code: "return None", msg: { payload: 1 } });
    assert.equal(msg, null);
});

py("an exception fails with its message and line, keeping printed output", async () => {
    await assert.rejects(
        runPython({ code: 'print("before")\nx = 1\nraise ValueError("bad value")', msg: {} }),
        (err) => {
            assert.equal(err.message, "ValueError: bad value (line 3)");
            assert.match(err.traceback, /Traceback/);
            assert.equal(err.logs, "before\n");
            return true;
        }
    );
});

py("a syntax error names its line", async () => {
    await assert.rejects(runPython({ code: "x = 1\nif x\n    pass", msg: {} }), /SyntaxError.*\(line 2\)/);
});

py("returning something that is not a dict fails", async () => {
    await assert.rejects(runPython({ code: "return 5", msg: {} }), /must return msg \(a dict\) or None, not int/);
});

py("code past the time limit is killed", async () => {
    const started = Date.now();
    await assert.rejects(
        runPython({ code: "import time\ntime.sleep(10)\nreturn msg", msg: {}, timeoutMs: 500 }),
        /did not finish within/
    );
    assert.ok(Date.now() - started < 5000);
});

py("printing cannot corrupt the result", async () => {
    const { msg } = await runPython({ code: 'import sys\nprint("{not json")\nsys.stderr.write("x")\nreturn msg', msg: { a: 1 } });
    assert.deepEqual(msg, { a: 1 });
});

test("a missing interpreter is reported plainly", async () => {
    await assert.rejects(runPython({ code: "return msg", msg: {}, python: "/nonexistent/python3" }), /is not installed/);
});

py("the node sends the result and shows printed output as a warning", async () => {
    const types = {};
    const RED = {
        nodes: {
            createNode(node, config) {
                node.id = config.id || "n1";
                node.z = "t1";
                node.handlers = {};
                node.statuses = [];
                node.warnings = [];
                node.on = (event, fn) => (node.handlers[event] = fn);
                node.status = (s) => node.statuses.push(s);
                node.warn = (w) => node.warnings.push(String(w));
                node.error = () => {};
                node.log = () => {};
            },
            registerType(name, ctor) {
                types[name] = ctor;
            },
        },
    };
    require("../nodes/intelfeed.js")(RED);
    const node = new types["intelfeed-python"]({ code: 'print("hi")\nmsg["payload"] += 1\nreturn msg' });
    const sent = await new Promise((resolve, reject) => {
        let out = null;
        node.handlers.input({ payload: 41 }, (m) => (out = m), (err) => (err ? reject(err) : resolve(out)));
    });
    assert.equal(sent.payload, 42);
    assert.deepEqual(node.warnings, ["hi"]);
});

test("the child process gets only the listed environment variables", () => {
    const { childEnv } = require("../lib/python");
    const before = { ...process.env };
    process.env.NODE_RED_CREDENTIAL_SECRET = "secret";
    process.env.INTELFEED_TOKEN = "token";
    process.env.INTELFEED_API_URL = "http://api";
    try {
        const env = childEnv();
        assert.equal(env.NODE_RED_CREDENTIAL_SECRET, undefined);
        assert.equal(env.INTELFEED_TOKEN, "token");
        assert.equal(env.INTELFEED_API_URL, "http://api");
        for (const name of Object.keys(env)) {
            assert.ok(["PATH", "HOME", "TZ", "LANG", "INTELFEED_API_URL", "INTELFEED_TOKEN"].includes(name), name);
        }
    } finally {
        for (const name of ["NODE_RED_CREDENTIAL_SECRET", "INTELFEED_TOKEN", "INTELFEED_API_URL"]) {
            if (before[name] === undefined) delete process.env[name];
            else process.env[name] = before[name];
        }
    }
});

py("the code cannot read Node-RED's own secrets from the environment", async () => {
    process.env.NODE_RED_CREDENTIAL_SECRET = "secret";
    try {
        const { msg } = await runPython({
            code: 'import os\nmsg["seen"] = os.environ.get("NODE_RED_CREDENTIAL_SECRET")\nreturn msg',
            msg: {},
        });
        assert.equal(msg.seen, null);
    } finally {
        delete process.env.NODE_RED_CREDENTIAL_SECRET;
    }
});
