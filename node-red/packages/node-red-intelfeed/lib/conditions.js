/**
 * The old engine's 14 conditions, evaluated over the facts object that
 * GET /api/automation/entries/{id}/facts returns. Same semantics as
 * app/automation/conditions.py, with one deliberate difference: an unknown
 * condition type or a broken config THROWS instead of counting as
 * "no match", so a flow's filter error is visible on the node.
 */

"use strict";

function asList(value) {
    if (!value) return [];
    if (typeof value === "string") {
        return value.split(",").map((s) => s.trim()).filter(Boolean);
    }
    return value.map((v) => String(v).trim()).filter(Boolean);
}

const EVALUATORS = {
    feed_matches(facts, config) {
        const feedIds = (config.feed_ids || []).map(String);
        const categoryIds = (config.category_ids || []).map(String);
        if (!feedIds.length && !categoryIds.length) return true;
        const feed = facts.feed || {};
        if (feedIds.includes(String(feed.id))) return true;
        return categoryIds.includes(String(feed.category_id));
    },

    content_contains(facts, config) {
        const pattern = config.pattern || "";
        if (!pattern) return true;
        const text = `${facts.title || ""} ${facts.content_text || ""} ${facts.summary || ""}`;
        if (config.is_regex) {
            return new RegExp(pattern, "i").test(text);
        }
        return text.toLowerCase().includes(pattern.toLowerCase());
    },

    severity_above(facts, config) {
        let min = config.min_cvss;
        if (min === undefined || min === null) min = config.threshold ?? 0;
        min = Number(min);
        if (Number.isNaN(min)) throw new Error("severity_above: min_cvss is not a number");
        return (facts.cves || []).some((c) => c.cvss !== null && c.cvss !== undefined && Number(c.cvss) >= min);
    },

    author_matches(facts, config) {
        const authors = asList(config.authors);
        if (!authors.length) return true;
        if (!facts.author) return false;
        const author = facts.author.toLowerCase();
        return authors.some((a) => author.includes(a.toLowerCase()));
    },

    tag_matches(facts, config) {
        const wanted = asList(config.tags);
        if (!wanted.length) return true;
        const tags = new Set((facts.tags || []).map((t) => t.toLowerCase()));
        return wanted.some((t) => tags.has(t.toLowerCase()));
    },

    feed_type_matches(facts, config) {
        const types = asList(config.types || config.feed_types);
        if (!types.length) return true;
        const feedType = (facts.feed || {}).type;
        return feedType ? types.includes(feedType) : false;
    },

    is_read(facts, config) {
        return Boolean(facts.is_read) === (config.value === undefined ? true : Boolean(config.value));
    },

    is_starred(facts, config) {
        return Boolean(facts.is_starred) === (config.value === undefined ? true : Boolean(config.value));
    },

    is_bookmarked(facts, config) {
        return Boolean(facts.is_bookmarked) === (config.value === undefined ? true : Boolean(config.value));
    },

    has_note(facts) {
        return Boolean(facts.has_note);
    },

    priority_score_above(facts, config) {
        const min = Number(config.min === undefined ? 1.0 : config.min);
        if (Number.isNaN(min)) throw new Error("priority_score_above: min is not a number");
        return facts.priority_score !== null && facts.priority_score !== undefined && facts.priority_score >= min;
    },

    has_signal(facts, config) {
        const types = asList(config.types);
        const signals = facts.signals || [];
        if (!types.length) return signals.length > 0;
        return signals.some((s) => types.includes(s.type || s));
    },

    entity_watchlisted(facts) {
        return (facts.watched_entities || []).length > 0;
    },

    has_observable(facts, config) {
        const kinds = asList(config.kinds);
        const roles = asList(config.roles);
        const sources = asList(config.sources);
        const allowedSources = sources.length ? sources : ["ai", "ttp", "manual", "publisher", "sighting"];
        const excludeTagged = !["false", "0", "no"].includes(String(config.exclude_infra_tagged ?? "true").toLowerCase());
        const minConf = config.min_confidence === undefined || config.min_confidence === "" ? null : Number(config.min_confidence);
        if (minConf !== null && Number.isNaN(minConf)) throw new Error("has_observable: min_confidence is not a number");
        return (facts.observables || []).some((o) => {
            if (o.denied) return false;
            if (allowedSources.length && !allowedSources.includes(o.source)) return false;
            if (kinds.length && !kinds.includes(o.kind)) return false;
            if (roles.length && !roles.includes(o.role)) return false;
            if (excludeTagged && o.infra_tag) return false;
            if (minConf !== null && !(Number(o.confidence) >= minConf)) return false;
            return true;
        });
    },
};

/**
 * Evaluate a condition tree against facts.
 * Returns { matched, decided } where decided names the condition that
 * settled the answer (for the node's status).
 */
function evaluate(condition, facts) {
    if (!condition || Object.keys(condition).length === 0) {
        return { matched: true, decided: "(no conditions)" };
    }
    if (condition.operator || condition.conditions) {
        const operator = (condition.operator || "AND").toUpperCase();
        const subs = condition.conditions || [];
        if (!subs.length) return { matched: true, decided: "(empty group)" };
        for (const sub of subs) {
            const result = evaluate(sub, facts);
            if (operator === "OR" && result.matched) return result;
            if (operator !== "OR" && !result.matched) return result;
        }
        return { matched: operator !== "OR", decided: `(${operator} group)` };
    }
    const type = condition.type || "";
    const evaluator = EVALUATORS[type];
    if (!evaluator) {
        throw new Error(`Unknown condition type: ${type}`);
    }
    const matched = evaluator(facts, condition.config || {});
    return { matched, decided: type };
}

module.exports = { evaluate, EVALUATORS };
