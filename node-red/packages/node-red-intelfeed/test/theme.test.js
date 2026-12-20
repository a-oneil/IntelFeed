"use strict";

// The theme plugin's registration: what Node-RED needs to serve the
// stylesheet and the page script, and to offer both colour schemes.

const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");

const PACKAGE = path.join(__dirname, "..");

function registered() {
    let plugin = null;
    require("../theme.js")({
        plugins: {
            registerPlugin(id, definition) {
                plugin = { id, ...definition };
            },
        },
    });
    return plugin;
}

test("the theme registers under the name settings.js selects", () => {
    const settings = fs.readFileSync(path.join(PACKAGE, "..", "..", "settings.js"), "utf8");
    assert.equal(registered().id, "intelfeed-theme");
    assert.match(settings, /theme: "intelfeed-theme"/);
});

test("the theme offers light and dark, so the editor can match either kind of app theme", () => {
    assert.deepEqual(registered().schemes, ["light", "dark"]);
});

test("no Monaco theme is fixed, so the code editor follows the scheme", () => {
    const settings = fs.readFileSync(path.join(PACKAGE, "..", "..", "settings.js"), "utf8");
    assert.equal(registered().monacoOptions, undefined);
    assert.doesNotMatch(settings, /vs-dark/);
});

test("every file the theme names exists", () => {
    const plugin = registered();
    for (const file of [...plugin.css, ...plugin.scripts]) {
        assert.ok(fs.existsSync(path.join(PACKAGE, file)), `${file} is missing`);
    }
});

test("the page script and the app agree on the storage key", () => {
    const script = fs.readFileSync(path.join(PACKAGE, "theme", "intelfeed-theme.js"), "utf8");
    const app = fs.readFileSync(
        path.join(PACKAGE, "..", "..", "..", "frontend", "src", "utils", "editorTheme.ts"),
        "utf8"
    );
    const key = /STORAGE_KEY = "([^"]+)"/.exec(script)[1];
    assert.match(app, new RegExp(`EDITOR_THEME_KEY = "${key}"`));
});
