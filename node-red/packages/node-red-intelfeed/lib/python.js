/**
 * Runs an intelfeed python node's code in a python3 child process, one
 * process per message (lib/python_runner.py). The message goes in as JSON
 * and the returned dict comes back as the new message, so the code only
 * sees what JSON can carry: Buffers, sockets and other objects are left
 * out and kept on the message unchanged.
 */

"use strict";

const { spawn } = require("node:child_process");
const path = require("node:path");

const RUNNER = path.join(__dirname, "python_runner.py");
// A result bigger than this is refused and the child killed.
const MAX_OUTPUT_BYTES = 16 * 1024 * 1024;

// The environment variables the code can read. The rest of the container's
// environment, which holds Node-RED's own secrets, is not passed on.
const CHILD_ENV = ["PATH", "HOME", "TZ", "LANG", "INTELFEED_API_URL", "INTELFEED_TOKEN"];

function childEnv() {
    const env = {};
    for (const name of CHILD_ENV) {
        if (process.env[name] !== undefined) env[name] = process.env[name];
    }
    return env;
}

/** The message as JSON can carry it: no _msgid, no circular or binary values. */
function toJson(msg) {
    const out = {};
    for (const [key, value] of Object.entries(msg || {})) {
        if (key === "_msgid") continue;
        const seen = new WeakSet();
        const text = JSON.stringify(value, (_k, v) => {
            if (v && typeof v === "object") {
                // A Buffer reaches the replacer as its toJSON() form.
                if (v.type === "Buffer" && Array.isArray(v.data)) return undefined;
                if (seen.has(v)) return undefined;
                seen.add(v);
            }
            return typeof v === "function" || typeof v === "bigint" ? undefined : v;
        });
        if (text !== undefined) out[key] = JSON.parse(text);
    }
    return out;
}

/**
 * The message to send: the original with the code's dict laid over it.
 * Keys the code deleted are deleted; keys it never saw (binary or
 * circular values, _msgid) stay.
 */
function merge(original, sent, returned) {
    const out = { ...original, ...returned };
    for (const key of Object.keys(sent)) {
        if (!(key in returned)) delete out[key];
    }
    return out;
}

/**
 * Run ``code`` against ``msg``. Resolves to {msg, logs}; msg is null when
 * the code returned None. Rejects with the Python error (its traceback on
 * err.traceback) or a timeout.
 */
function runPython({ code, msg, timeoutMs = 30000, python = process.env.INTELFEED_PYTHON || "python3" }) {
    const sent = toJson(msg);
    return new Promise((resolve, reject) => {
        let child;
        try {
            // -I: no user site-packages, no PYTHON* env vars, and the
            // runner's folder is not put on the import path.
            child = spawn(python, ["-I", RUNNER], { stdio: ["pipe", "pipe", "pipe"], env: childEnv() });
        } catch (err) {
            reject(err);
            return;
        }
        const out = [];
        const errOut = [];
        let size = 0;
        let settled = false;
        const finish = (fn, value) => {
            if (settled) return;
            settled = true;
            clearTimeout(timer);
            fn(value);
        };
        const timer = setTimeout(() => {
            child.kill("SIGKILL");
            finish(reject, new Error(`Python did not finish within ${Math.round(timeoutMs / 1000)}s`));
        }, timeoutMs);

        child.on("error", (err) => {
            const text = err.code === "ENOENT" ? `${python} is not installed in this Node-RED` : err.message;
            finish(reject, new Error(text));
        });
        child.stdout.on("data", (chunk) => {
            size += chunk.length;
            if (size > MAX_OUTPUT_BYTES) {
                child.kill("SIGKILL");
                finish(reject, new Error("Python returned more than 16 MB"));
                return;
            }
            out.push(chunk);
        });
        child.stderr.on("data", (chunk) => errOut.push(chunk));
        child.on("close", (exitCode) => {
            const text = Buffer.concat(out).toString("utf8");
            let result;
            try {
                result = JSON.parse(text);
            } catch {
                const stderr = Buffer.concat(errOut).toString("utf8").trim();
                finish(reject, new Error(stderr.split("\n").pop() || `Python exited with code ${exitCode}`));
                return;
            }
            if (result.error) {
                const err = new Error(result.error);
                err.traceback = result.traceback || "";
                err.logs = result.logs || "";
                finish(reject, err);
                return;
            }
            finish(resolve, {
                msg: result.msg === null ? null : merge(msg, sent, result.msg),
                logs: result.logs || "",
            });
        });
        child.stdin.on("error", () => {}); // a child that died early; "close" reports it
        child.stdin.end(JSON.stringify({ code, msg: sent }));
    });
}

module.exports = { runPython, toJson, merge, childEnv };
