/**
 * The IntelFeed editor theme. Declaring one scheme turns Node-RED's own
 * light/dark switching off entirely: the editor has one look, driven by
 * theme/intelfeed.css and the --if-* tokens the Automation page injects
 * from the user's active app theme. "dark" keeps the parts the CSS does
 * not reach (Monaco, mermaid, the fringe surfaces) on the palette that
 * fits the IntelFeed default.
 */

"use strict";

module.exports = function (RED) {
    RED.plugins.registerPlugin("intelfeed-theme", {
        type: "node-red-theme",
        css: ["theme/intelfeed.css"],
        schemes: ["dark"],
        monacoOptions: { theme: "vs-dark" },
    });
};
