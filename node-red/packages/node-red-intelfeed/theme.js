/**
 * The IntelFeed editor theme. theme/intelfeed.css paints the editor from
 * the --if-* tokens of the user's app theme, and theme/intelfeed-theme.js
 * (an editor page script) sets those tokens and picks the light or dark
 * scheme to match. Both schemes are declared so Node-RED switches the
 * parts the stylesheet does not repaint (Monaco, mermaid diagrams).
 */

"use strict";

module.exports = function (RED) {
    RED.plugins.registerPlugin("intelfeed-theme", {
        type: "node-red-theme",
        css: ["theme/intelfeed.css"],
        scripts: ["theme/intelfeed-theme.js"],
        schemes: ["light", "dark"],
    });
};
