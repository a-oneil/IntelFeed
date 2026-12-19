/**
 * Slack, Discord and plain-JSON webhook bodies: the old engine's builders
 * (app/automation/actions.py) ported to JavaScript for the intelfeed
 * format node. Pure functions — no network calls. Each build* returns a
 * LIST of payloads; long briefings split across messages so nothing is
 * silently truncated (Discord: 10 embeds / ~5500 chars per message, 4000
 * per embed; Slack: 48 blocks per message, 2900 chars per section).
 */

"use strict";

const DISCORD_EMBED_LIMIT = 4000;
const DISCORD_MSG_CHAR_LIMIT = 5500;
const DISCORD_MSG_EMBED_LIMIT = 10;
const DISCORD_COLOR = 0xf78166;

const SLACK_SECTION_LIMIT = 2900;
const SLACK_HEADER_LIMIT = 150;
const SLACK_MSG_BLOCK_LIMIT = 48;

const MD_LINK_RE = /!?\[([^\]]+)\]\((https?:\/\/[^)\s]+)\)/g;
const MD_BOLD_RE = /\*\*(.+?)\*\*/g;
const MD_BOLD_UNDER_RE = /__(.+?)__/g;
const MD_STRIKE_RE = /~~(.+?)~~/g;
const MD_BULLET_RE = /^(\s*)[-*]\s+/;
const MD_HEADING_RE = /^#{1,6}\s+(.*)$/;
const MRKDWN_MARKS_RE = /[*_~`]/g;

function splitForDiscord(text, chunkSize = DISCORD_EMBED_LIMIT) {
    text = (text || "").trim();
    if (text.length <= chunkSize) return text ? [text] : [];
    const chunks = [];
    let remaining = text;
    while (remaining) {
        if (remaining.length <= chunkSize) {
            chunks.push(remaining);
            break;
        }
        const window = remaining.slice(0, chunkSize);
        let splitAt = window.lastIndexOf("\n\n");
        if (splitAt < chunkSize / 2) splitAt = window.lastIndexOf("\n");
        if (splitAt < chunkSize / 2) splitAt = window.lastIndexOf(" ");
        if (splitAt <= 0) splitAt = chunkSize;
        chunks.push(remaining.slice(0, splitAt).trim());
        remaining = remaining.slice(splitAt).trim();
    }
    return chunks.filter(Boolean);
}

function markdownToMrkdwn(text) {
    const out = [];
    let inFence = false;
    for (const original of (text || "").split("\n")) {
        let line = original;
        if (line.trimStart().startsWith("```")) {
            inFence = !inFence;
            out.push(line);
            continue;
        }
        if (inFence || MD_HEADING_RE.test(line)) {
            out.push(line);
            continue;
        }
        line = line.replace(MD_LINK_RE, "<$2|$1>");
        line = line.replace(MD_BOLD_RE, "*$1*");
        line = line.replace(MD_BOLD_UNDER_RE, "*$1*");
        line = line.replace(MD_STRIKE_RE, "~$1~");
        line = line.replace(MD_BULLET_RE, "$1\u2022 ");
        out.push(line);
    }
    return out.join("\n");
}

function slackBlocksFromText(text) {
    const blocks = [];
    let buf = [];
    const flush = () => {
        const joined = buf.join("\n").trim();
        buf = [];
        for (const chunk of splitForDiscord(joined, SLACK_SECTION_LIMIT)) {
            blocks.push({ type: "section", text: { type: "mrkdwn", text: chunk } });
        }
    };
    for (const line of (text || "").split("\n")) {
        const heading = line.match(MD_HEADING_RE);
        if (heading) {
            flush();
            const title = heading[1].replace(MRKDWN_MARKS_RE, "").trim().slice(0, SLACK_HEADER_LIMIT);
            if (title) blocks.push({ type: "header", text: { type: "plain_text", text: title } });
        } else if (["---", "***", "___"].includes(line.trim())) {
            flush();
            blocks.push({ type: "divider" });
        } else {
            buf.push(line);
        }
    }
    flush();
    return blocks;
}

function slackBlockMessages(blocks, { username, channel, fallbackText }) {
    const payloads = [];
    for (let i = 0; i < blocks.length; i += SLACK_MSG_BLOCK_LIMIT) {
        const payload = {
            text: i === 0 ? fallbackText : `${fallbackText} (continued)`,
            username,
            icon_emoji: ":shield:",
            unfurl_links: false,
            unfurl_media: false,
            blocks: blocks.slice(i, i + SLACK_MSG_BLOCK_LIMIT),
        };
        if (channel) payload.channel = channel.startsWith("#") ? channel : `#${channel}`;
        payloads.push(payload);
    }
    return payloads;
}

function discordEmbedMessages(text, username) {
    const chunks = splitForDiscord(text);
    const messages = [];
    let group = [];
    let groupLen = 0;
    const flush = () => {
        if (group.length) {
            messages.push({
                username,
                embeds: group.map((c) => ({ description: c, color: DISCORD_COLOR })),
            });
            group = [];
            groupLen = 0;
        }
    };
    for (const ch of chunks) {
        if (group.length && (group.length >= DISCORD_MSG_EMBED_LIMIT || groupLen + ch.length > DISCORD_MSG_CHAR_LIMIT)) {
            flush();
        }
        group.push(ch);
        groupLen += ch.length;
    }
    flush();
    return messages;
}

/**
 * Build webhook payloads from the format node's inputs.
 * input: { platform: slack|discord|json, title, link, message, username, channel, entries }
 * Returns a list of JSON bodies to POST in order.
 */
function buildPayloads(input) {
    const platform = input.platform || "json";
    const username = input.username || "IntelFeed";
    const title = input.title || "";
    const link = input.link || "";
    const message = input.message || "";

    if (platform === "slack") {
        const blocks = [];
        if (title) {
            const head = link ? `*<${link}|${title}>*` : `*${title}*`;
            blocks.push({ type: "section", text: { type: "mrkdwn", text: head } });
        }
        blocks.push(...slackBlocksFromText(markdownToMrkdwn(message)));
        for (const entry of input.entries || []) {
            const line = entry.url ? `\u2022 <${entry.url}|${entry.title || "Untitled"}>` : `\u2022 ${entry.title || "Untitled"}`;
            blocks.push({ type: "section", text: { type: "mrkdwn", text: line } });
        }
        const fallback = title || message.slice(0, 150) || "IntelFeed";
        return slackBlockMessages(blocks, { username, channel: input.channel || "", fallbackText: fallback });
    }

    if (platform === "discord") {
        let text = message;
        if (title) text = link ? `**[${title}](${link})**\n\n${text}` : `**${title}**\n\n${text}`;
        for (const entry of input.entries || []) {
            text += `\n- ${entry.url ? `[${entry.title || "Untitled"}](${entry.url})` : entry.title || "Untitled"}`;
        }
        return discordEmbedMessages(text, username);
    }

    const payload = { message, title: title || null, url: link || null };
    if (input.channel) payload.channel = input.channel;
    if (input.entries && input.entries.length) {
        payload.entries = input.entries.map((e) => ({ id: e.id, title: e.title, url: e.url }));
    }
    return [payload];
}

module.exports = {
    buildPayloads,
    splitForDiscord,
    markdownToMrkdwn,
    slackBlocksFromText,
    slackBlockMessages,
    discordEmbedMessages,
};
