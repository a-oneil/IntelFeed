"use strict";

/** {{a.b.c}} over the message, nothing else. Missing paths render empty. */
function render(template, msg) {
    return String(template || "").replace(/\{\{\s*([\w.$]+)\s*\}\}/g, (_m, path) => {
        let value = msg;
        for (const part of path.split(".")) {
            if (value === null || value === undefined) return "";
            value = value[part];
        }
        return value === null || value === undefined ? "" : String(value);
    });
}

module.exports = { render };
