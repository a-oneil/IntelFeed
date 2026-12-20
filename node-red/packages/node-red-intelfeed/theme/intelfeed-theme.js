/**
 * Runs in the editor page. Applies the IntelFeed app theme that the
 * Automation page saves in localStorage (the app and the editor share an
 * origin), and applies it again whenever the app saves a change. The
 * embedded editor and the pop-out tab both read the same saved theme.
 *
 * The saved value is {scheme: "light" | "dark", tokens: {name: value}}.
 * Each token becomes an --if-<name> variable for theme/intelfeed.css. The
 * scheme is stored as Node-RED's own "view-dark-theme" setting, which
 * picks the light or dark palette for everything the stylesheet does not
 * repaint (Monaco, mermaid diagrams).
 */
(function () {
    "use strict";

    // Keep in step with EDITOR_THEME_KEY in frontend/src/utils/editorTheme.ts.
    var STORAGE_KEY = "intelfeed-editor-theme";
    var NR_SCHEME_KEY = "view-dark-theme";
    var SVG_NS = "http://www.w3.org/2000/svg";

    function readSaved() {
        try {
            var saved = JSON.parse(localStorage.getItem(STORAGE_KEY) || "null");
            if (saved && (saved.scheme === "light" || saved.scheme === "dark") && saved.tokens) return saved;
        } catch (err) {
            // Unreadable value: treated as nothing saved.
        }
        return null;
    }

    /** Any CSS colour as [r, g, b] in 0-1, resolved by the browser. */
    function parseColor(color) {
        var probe = document.createElement("span");
        probe.style.color = color;
        document.documentElement.appendChild(probe);
        var parts = getComputedStyle(probe).color.match(/\d+(\.\d+)?/g);
        probe.remove();
        if (!parts || parts.length < 3) return null;
        return [Number(parts[0]) / 255, Number(parts[1]) / 255, Number(parts[2]) / 255];
    }

    // The IntelFeed node icon is a white SVG drawn as an <image>, which CSS
    // cannot fill. This filter replaces the icon's colour with the accent;
    // intelfeed.css applies it through --if-node-icon-filter.
    function tintNodeIcon(accent) {
        var rgb = accent && parseColor(accent);
        if (!rgb || !document.body) return;
        var matrix = document.querySelector("#if-icon-tint feColorMatrix");
        if (!matrix) {
            var svg = document.createElementNS(SVG_NS, "svg");
            svg.setAttribute("width", "0");
            svg.setAttribute("height", "0");
            svg.setAttribute("aria-hidden", "true");
            svg.style.position = "absolute";
            var filter = document.createElementNS(SVG_NS, "filter");
            filter.id = "if-icon-tint";
            // Filters work in linearRGB by default, which would shift the
            // constants below away from the accent.
            filter.setAttribute("color-interpolation-filters", "sRGB");
            matrix = document.createElementNS(SVG_NS, "feColorMatrix");
            matrix.setAttribute("type", "matrix");
            filter.appendChild(matrix);
            svg.appendChild(filter);
            document.body.appendChild(svg);
        }
        matrix.setAttribute("values", "0 0 0 0 " + rgb[0] + " 0 0 0 0 " + rgb[1] + " 0 0 0 0 " + rgb[2] + " 0 0 0 1 0");
        document.documentElement.style.setProperty("--if-node-icon-filter", "url(#if-icon-tint)");
    }

    // What Node-RED does when its own light/dark setting changes.
    function applyScheme(scheme) {
        var dark = scheme === "dark";
        localStorage.setItem(NR_SCHEME_KEY, scheme);
        document.documentElement.classList.toggle("nr-theme-dark", dark);
        if (window.monaco && window.monaco.editor) window.monaco.editor.setTheme(dark ? "vs-dark" : "vs");
        var mermaid = window.RED && window.RED.editor && window.RED.editor.mermaid;
        if (mermaid && mermaid.setTheme) mermaid.setTheme(dark);
    }

    function apply() {
        var saved = readSaved();
        if (!saved) {
            // Nothing saved in this browser: intelfeed.css falls back to the
            // app's default theme, which is dark.
            applyScheme("dark");
            return;
        }
        var root = document.documentElement;
        Object.keys(saved.tokens).forEach(function (name) {
            root.style.setProperty("--if-" + name, saved.tokens[name]);
        });
        applyScheme(saved.scheme);
        tintNodeIcon(saved.tokens.accent);
    }

    // The scheme is written before the editor starts, so the editor reads it
    // as its own setting. The icon filter needs <body>, hence the second run.
    apply();
    if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", apply);
    window.addEventListener("storage", function (event) {
        if (event.key === STORAGE_KEY) apply();
    });
})();
