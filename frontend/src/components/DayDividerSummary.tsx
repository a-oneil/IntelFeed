import { IconSparkles, IconVolume2 } from "@tabler/icons-react";
import { useMemo, useRef, useState, type MouseEvent } from "react";
import { useNavigate } from "react-router-dom";
import Markdown from "react-markdown";
import remarkGfm from "remark-gfm";
import {
  useDailySummary,
  useGenerateDailySummary,
  type DailySummaryFilters,
} from "@/hooks/useDailySummary";
import {
  useDayEntities,
  type DayActor,
  type DayMalware,
  type DayVendor,
  type DayProduct,
  type DayCountry,
  type DayTool,
} from "@/hooks/useDayEntities";
import { usePlayerStore } from "@/stores/playerStore";
import { useUIStore } from "@/stores/uiStore";
import type { EntityType } from "@/stores/intelStore";
import { useTts } from "@/hooks/useTts";
import { extractSpeechParagraphs } from "@/utils/speechPreprocess";
import type { PluggableList } from "unified";
import {
  remarkEntityLinks,
  countEntityMentions,
  type RemarkEntityLink,
  type RemarkEntityLinkOptions,
} from "@/utils/remarkEntityLinks";
import { ENTITY_COLOR_MAP } from "@/utils/entityTheme";
import { EntityPopover } from "@/components/EntityPopover";
import type {
  HighlightEntity,
  HighlightEntityMeta,
} from "@/components/InlineEntityHighlighter";
import { SummarySelectionMenu } from "@/components/SummarySelectionMenu";
import { Hint } from "@/components/primitives";
import { RowMenu } from "@/components/engine/RowMenu";
import styles from "./DayDividerSummary.module.css";
import { useOpenEntity } from "@/components/sidePanel/entityOpen";

interface Props {
  dayKey: string;          // "YYYY-MM-DD"
  dayCount: number;        // how many entries fall in this day
  filters: DailySummaryFilters;
  label?: string;          // "Today" / "Yesterday" / "Mon, Jul 8" — for read-aloud
}

type MetaFact = { label: string; value: string };
type MetaLink = { label: string; url: string };

/** Match the entity profile routes the remark plugin emits. The popover lookup and per-type styling both key off these. group 2 = entity slug. */
const ENTITY_HREF_RE =
  /^\/(intelligence|workbench)\/(threat_actor|actor|malware|cve|ttp|vendor|product|country|sector|tool|mitigation)\//;

function entityTypeFromHref(href: string | undefined): string | null {
  if (!href) return null;
  const m = ENTITY_HREF_RE.exec(href);
  if (!m) return null;
  return m[2];
}

function withWiki(links: MetaLink[], url: string | null): MetaLink[] {
  if (url) links.push({ label: "Wikipedia", url });
  return links;
}

// Build the popover metadata for each named-entity type from the day-entities payload — mirrors the entry reader's builders so the tooltip is identical.
function actorMeta(a: DayActor): HighlightEntityMeta {
  const facts: MetaFact[] = [];
  if (a.motivation) facts.push({ label: "Motivation", value: a.motivation });
  if (a.country) facts.push({ label: "Origin", value: a.country });
  if (a.targeted_sectors?.length)
    facts.push({ label: "Targets", value: a.targeted_sectors.slice(0, 3).join(", ") });
  const links: MetaLink[] = [];
  if (a.mitre_id) links.push({ label: "MITRE ATT&CK", url: `https://attack.mitre.org/groups/${a.mitre_id}/` });
  return metaBase(a, facts, withWiki(links, a.wikipedia_url));
}

function malwareMeta(m: DayMalware): HighlightEntityMeta {
  const facts: MetaFact[] = [];
  if (m.malware_type) facts.push({ label: "Type", value: m.malware_type });
  const links: MetaLink[] = [];
  if (m.malpedia_url) links.push({ label: "Malpedia", url: m.malpedia_url });
  return metaBase(m, facts, withWiki(links, m.wikipedia_url));
}

function vendorMeta(v: DayVendor): HighlightEntityMeta {
  const facts: MetaFact[] = [];
  if (v.vendor_type) facts.push({ label: "Type", value: v.vendor_type });
  const links: MetaLink[] = [];
  if (v.website) links.push({ label: "Website", url: v.website });
  return metaBase(v, facts, withWiki(links, v.wikipedia_url));
}

function productMeta(p: DayProduct): HighlightEntityMeta {
  const facts: MetaFact[] = [];
  if (p.product_type) facts.push({ label: "Type", value: p.product_type });
  const links: MetaLink[] = [];
  if (p.website) links.push({ label: "Website", url: p.website });
  return metaBase(p, facts, withWiki(links, p.wikipedia_url));
}

function countryMeta(c: DayCountry): HighlightEntityMeta {
  const facts: MetaFact[] = [];
  if (c.region) facts.push({ label: "Region", value: c.region });
  return metaBase(c, facts, withWiki([], c.wikipedia_url));
}

function toolMeta(t: DayTool): HighlightEntityMeta {
  const facts: MetaFact[] = [];
  if (t.tool_type) facts.push({ label: "Type", value: t.tool_type });
  if (t.platforms?.length) facts.push({ label: "Platforms", value: t.platforms.slice(0, 3).join(", ") });
  const links: MetaLink[] = [];
  if (t.github_url) links.push({ label: "GitHub", url: t.github_url });
  if (t.malpedia_url) links.push({ label: "Malpedia", url: t.malpedia_url });
  const artifacts: MetaFact[] = [];
  for (const [key, raw] of Object.entries(t.detection_artifacts ?? {})) {
    const value = Array.isArray(raw) ? raw.join(", ") : String(raw ?? "");
    if (value && value !== "null" && value !== "{}")
      artifacts.push({ label: key.replace(/_/g, " "), value });
  }
  return { ...metaBase(t, facts, withWiki(links, t.wikipedia_url)), artifacts };
}

function metaBase(
  o: {
    description: string | null;
    aliases: string[];
    wikipedia_image_url: string | null;
    article_count: number;
    first_seen_at: string | null;
  },
  facts: MetaFact[],
  links: MetaLink[],
): HighlightEntityMeta {
  return {
    description: o.description,
    facts,
    aliases: o.aliases,
    links,
    image_url: o.wikipedia_image_url,
    article_count: o.article_count,
    first_seen_at: o.first_seen_at ?? undefined,
  };
}

function dayWindowIso(dayKey: string): { since: string; before: string } | null {
  const m = /^(\d{4})-(\d{2})-(\d{2})$/.exec(dayKey);
  if (!m) return null;
  const [, y, mo, d] = m;
  const start = new Date(Number(y), Number(mo) - 1, Number(d), 0, 0, 0, 0);
  const end = new Date(Number(y), Number(mo) - 1, Number(d), 23, 59, 59, 999);
  return { since: start.toISOString(), before: end.toISOString() };
}

/** Inline highlighting: underline only the first mention of each entity, and never countries. Every mention, countries included, is listed and counted in the entity column beside the text. */
const INLINE_LINK_OPTIONS: RemarkEntityLinkOptions = {
  firstMentionOnly: true,
  skipTypes: ["country"],
};

/** Groups of the "In this summary" column, in display order. Keys are HighlightEntity types. */
const RAIL_GROUPS: { type: string; label: string }[] = [
  { type: "cve", label: "Vulnerabilities" },
  { type: "threat_actor", label: "Threat actors" },
  { type: "malware", label: "Malware" },
  { type: "tool", label: "Tools" },
  { type: "ttp", label: "Techniques" },
  { type: "vendor", label: "Vendors" },
  { type: "product", label: "Products" },
  { type: "mitigation", label: "Mitigations" },
  { type: "country", label: "Countries" },
];

type RailItem = { href: string; entity: HighlightEntity; count: number; label: string };
type SummarySection = { title: string; slug: string; count: number };

function slugify(s: string): string {
  return s.toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-+|-+$/g, "");
}

function isTldrHeading(s: string): boolean {
  return /^tl;?\s*dr$/i.test(s.trim());
}

/** Plain text of a hast node (react-markdown passes `node` to component overrides). */
function hastText(node: unknown): string {
  if (!node || typeof node !== "object") return "";
  const n = node as { type?: string; value?: string; children?: unknown[] };
  if (n.type === "text") return n.value ?? "";
  return (n.children ?? []).map(hastText).join("");
}

/** The summary's `## ` sections after the TL;DR, each with a count: its `### ` subsections, else its list items, else its paragraphs. */
function summarySections(summary: string): SummarySection[] {
  const out: SummarySection[] = [];
  const blocks = summary.split(/^##\s+/m).slice(1);
  for (const block of blocks) {
    const nl = block.indexOf("\n");
    const title = (nl === -1 ? block : block.slice(0, nl)).trim();
    if (!title || isTldrHeading(title)) continue;
    const body = nl === -1 ? "" : block.slice(nl + 1);
    const h3 = (body.match(/^###\s+/gm) ?? []).length;
    const items = (body.match(/^\s*(?:[-*]|\d+\.)\s+/gm) ?? []).length;
    const paras = body.split(/\n\s*\n/).filter((p) => p.trim() && !/^\s*-{3,}\s*$/.test(p)).length;
    out.push({ title, slug: slugify(title), count: h3 || items || paras });
  }
  return out;
}

function wordCount(summary: string): number {
  return summary
    .replace(/\]\([^)]*\)/g, "]")
    .replace(/[#*_>`[\]|]/g, " ")
    .split(/\s+/)
    .filter((w) => /\w/.test(w)).length;
}

/** Slice the summary down to its TL;DR section (everything before the second top-level `## ` heading). If the model didn't structure with sections, the whole summary is returned. */
function tldrOnly(summary: string): string {
  const lines = summary.split("\n");
  let seenH2 = 0;
  for (let i = 0; i < lines.length; i++) {
    if (/^##\s+/.test(lines[i])) {
      seenH2 += 1;
      if (seenH2 === 2) {
        return lines.slice(0, i).join("\n").trim();
      }
    }
  }
  return summary;
}

export function DayDividerSummary({ dayKey, dayCount, filters, label }: Props) {
  const navigate = useNavigate();
  const { data: cached, isLoading: cacheLoading } = useDailySummary(dayKey, filters);
  const generate = useGenerateDailySummary();

  // Read-aloud reuses the global speech player. A hidden full-summary render (below) is the extraction source so we speak the whole thing even when the visible body is collapsed to the TL;DR.
  const speechEntryId = `daily-summary:${dayKey}`;
  const playSpeech = usePlayerStore((s) => s.playSpeech);
  const stopSpeech = usePlayerStore((s) => s.stopSpeech);
  const stopAudio = usePlayerStore((s) => s.stop);
  const isSpeechForThis = usePlayerStore((s) => s.speechTrack?.entryId === speechEntryId);
  const isTtsForThis = usePlayerStore(
    (s) => s.mode === "audio" && s.currentTrack?.kind === "tts" && s.currentTrack?.entryId === speechEntryId,
  );
  const isSpeaking = isSpeechForThis || isTtsForThis;
  const readAloudEngine = useUIStore((s) => s.readAloudEngine);
  const tts = useTts();
  const speechSupported =
    typeof window !== "undefined" && "speechSynthesis" in window;
  const readAloudAvailable = readAloudEngine === "server" || speechSupported;
  const fullBodyRef = useRef<HTMLDivElement>(null);
  // Visible, entity-highlighted body — the selection-menu scopes to this element so highlighting text raises the same create-note/entity menu as the reader.
  const bodyRef = useRef<HTMLDivElement>(null);

  const handleListen = async () => {
    if (isSpeaking) {
      if (isTtsForThis) stopAudio();
      else stopSpeech();
      return;
    }
    const scope = label ? ` for ${label}` : "";
    const paragraphs = extractSpeechParagraphs(
      fullBodyRef.current,
      `Daily summary${scope}`,
    );
    if (paragraphs.length === 0) return;
    const title = `Daily summary${label ? `: ${label}` : ""}`;
    const speakViaBrowser = () =>
      playSpeech({
        entryId: speechEntryId,
        title,
        feedTitle: "IntelFeed Daily Summary",
        paragraphs,
      });
    if (readAloudEngine === "server") {
      // Text is resolved server-side from the cached summary (matches the morning pre-generation); pass the same filters used to fetch it. Falls back to the browser voice (reading the rendered paragraphs) if server read-aloud is unavailable.
      const ok = await tts.start({
        source: "summary",
        id: dayKey,
        filters: filters as unknown as Record<string, unknown>,
        track: { entryId: speechEntryId, title, feedTitle: "IntelFeed Daily Summary" },
      });
      if (ok !== false) return;
      if (speechSupported) speakViaBrowser();
      return;
    }
    speakViaBrowser();
  };
  const dayWin = useMemo(() => dayWindowIso(dayKey), [dayKey]);
  // Only fetch entities once we actually have a summary to highlight against.
  const hasSummary = !!cached?.summary;
  const { data: dayEntities } = useDayEntities(
    dayKey,
    dayWin?.since ?? null,
    dayWin?.before ?? null,
    { feed_id: filters.feed_id, category_id: filters.category_id },
    hasSummary,
  );
  // The remark plugin highlights entity mentions as anchors at the markdown-AST level (safe — react-markdown owns the DOM), and `entityByHref` maps each anchor's href back to a rich HighlightEntity so hovering it shows the same popover the entry reader uses. Both are built in one pass: each entity emits one link per surface form (matched_names first — the exact wording the model saw — then name/aliases), all pointing at the same href + metadata.
  const { linkEntities, entityByHref } = useMemo(() => {
    const links: RemarkEntityLink[] = [];
    const byHref = new Map<string, HighlightEntity>();
    if (!dayEntities) return { linkEntities: links, entityByHref: byHref };

    const register = (
      remarkType: string,
      href: string,
      entity: HighlightEntity,
      values: string[],
    ) => {
      byHref.set(href, entity);
      const seen = new Set<string>();
      for (const v of values) {
        if (!v) continue;
        const key = v.toLowerCase();
        if (seen.has(key)) continue;
        seen.add(key);
        links.push({ type: remarkType, value: v, href });
      }
    };

    for (const c of dayEntities.cves) {
      register("cve", `/workbench/cve/${c.id}`, {
        id: c.id,
        type: "cve",
        value: c.cve_id,
        cveMeta: {
          cvss_score: c.cvss_score,
          severity: c.severity,
          description: c.description,
          exploit_status: c.exploit_status,
          first_seen_at: c.first_seen_at ?? "",
          epss_score: c.epss_score,
          is_kev: c.is_kev,
          github_poc_count: c.github_poc_count,
          metasploit_module: c.metasploit_module,
        },
      }, [c.cve_id]);
    }
    for (const t of dayEntities.ttps) {
      register("ttp", `/workbench/ttp/${t.id}`, {
        id: t.id,
        type: "ttp",
        value: t.technique_id,
        ttpMeta: {
          technique_id: t.technique_id,
          technique_name: t.technique_name,
          tactic: t.tactic,
          description: t.description,
          article_count: t.article_count,
          first_seen_at: t.first_seen_at ?? "",
        },
      }, [t.technique_id, t.technique_name]);
    }

    function registerNamed<
      T extends { id: string; name: string; aliases: string[]; matched_names: string[] },
    >(
      type: HighlightEntity["type"],
      remarkType: string,
      hrefBase: string,
      items: T[],
      metaFor: (item: T) => HighlightEntityMeta,
    ) {
      for (const it of items) {
        register(
          remarkType,
          `${hrefBase}/${it.id}`,
          { id: it.id, type, value: it.name, meta: metaFor(it) },
          [...(it.matched_names ?? []), it.name, ...it.aliases],
        );
      }
    }
    registerNamed("threat_actor", "threat_actor", "/workbench/threat_actor", dayEntities.actors, actorMeta);
    registerNamed("malware", "malware", "/workbench/malware", dayEntities.malware, malwareMeta);
    registerNamed("vendor", "vendor", "/workbench/vendor", dayEntities.vendors, vendorMeta);
    registerNamed("product", "product", "/workbench/product", dayEntities.products, productMeta);
    registerNamed("country", "country", "/workbench/country", dayEntities.countries, countryMeta);
    registerNamed("tool", "tool", "/workbench/tool", dayEntities.tools, toolMeta);

    for (const m of dayEntities.mitigations) {
      register("mitigation", `/workbench/mitigation/${m.id}`, {
        id: m.id,
        type: "mitigation",
        value: m.name,
        meta: {
          description: m.description,
          aliases: [],
          facts: m.mitre_id ? [{ label: "MITRE ID", value: m.mitre_id }] : [],
          links: withWiki(
            m.mitre_url ? [{ label: "MITRE ATT&CK", url: m.mitre_url }] : [],
            m.wikipedia_url,
          ),
          image_url: m.wikipedia_image_url,
          article_count: m.article_count,
          first_seen_at: m.first_seen_at ?? undefined,
        },
      }, [m.name, m.mitre_id ?? ""]);
    }
    return { linkEntities: links, entityByHref: byHref };
  }, [dayEntities]);

  // IMPORTANT: pass as [plugin, options] tuple — not remarkEntityLinks(linkEntities). The latter returns the transformer, and unified then treats the transformer itself as the plugin, calls it with undefined as args, and never registers a real transformer — so `tree` ends up undefined inside our walker.
  const remarkPlugins = useMemo<PluggableList>(
    () => [remarkGfm, [remarkEntityLinks, linkEntities, INLINE_LINK_OPTIONS]],
    [linkEntities],
  );

  const summaryText = cached?.summary ?? "";

  // "In this summary": every entity the summary mentions, grouped by type, with how often it is mentioned. Counted with the plugin's own matching rules, so the list agrees with what gets underlined.
  const railGroups = useMemo(() => {
    if (!summaryText || entityByHref.size === 0) return [];
    const counts = countEntityMentions(summaryText, linkEntities);
    const byType = new Map<string, RailItem[]>();
    for (const [href, count] of counts) {
      const entity = entityByHref.get(href);
      if (!entity) continue;
      const label = entity.type === "ttp" ? entity.ttpMeta?.technique_name || entity.value : entity.value;
      const list = byType.get(entity.type) ?? [];
      list.push({ href, entity, count, label });
      byType.set(entity.type, list);
    }
    return RAIL_GROUPS.flatMap((g) => {
      const items = byType.get(g.type);
      if (!items?.length) return [];
      items.sort((a, b) => b.count - a.count || a.label.localeCompare(b.label));
      return [{ ...g, items, total: items.reduce((n, it) => n + it.count, 0) }];
    });
  }, [summaryText, linkEntities, entityByHref]);

  const sections = useMemo(() => summarySections(summaryText), [summaryText]);
  const words = useMemo(() => wordCount(summaryText), [summaryText]);
  const [countriesOpen, setCountriesOpen] = useState(false);

  // Hover popover state — driven by the entity anchors the remark plugin emits. Opening on a 300ms hover-in delay (matching the reader) and closing on outside-click / Escape, or for a hover-opened card when the pointer moves away (all handled inside EntityPopover), means we never touch react-markdown's DOM, so React reconciliation stays intact.
  const [popover, setPopover] = useState<{
    entity: HighlightEntity;
    x: number;
    y: number;
    anchor: HTMLElement | null;
  } | null>(null);
  const hoverTimer = useRef<ReturnType<typeof setTimeout> | null>(null);
  const openEntityPanel = useOpenEntity();

  const openPopoverFor = (href: string | undefined, el: HTMLElement, viaHover = false) => {
    if (!href) return;
    const entity = entityByHref.get(href);
    if (!entity) return;
    const rect = el.getBoundingClientRect();
    setPopover({ entity, x: rect.left + rect.width / 2, y: rect.bottom + 4, anchor: viaHover ? el : null });
  };
  // Collapsed by default. The divider component remounts whenever the view mode changes (magazine ↔ list ↔ compact) or the page reloads, so expanding by default would re-expand on every remount and force the user to re-collapse it. Showing it collapsed keeps the list scannable; the user clicks Expand when they want to read.
  const [showFull, setShowFull] = useState(false);

  // While the initial cache lookup is in flight, show nothing — avoids a flash of the "Summarize" button only to be replaced by an existing summary.
  if (cacheLoading) return null;

  const summary = cached?.summary ?? null;
  const isGenerating = generate.isPending;
  const errorMessage = (() => {
    const err = generate.error as { response?: { data?: { message?: string } } } | null;
    if (!err) return null;
    return err.response?.data?.message ?? (generate.error as Error)?.message ?? "Could not generate the summary";
  })();

  const handleGenerate = (force: boolean) => {
    const win = dayWindowIso(dayKey);
    if (!win) return;
    generate.mutate({
      day_key: dayKey,
      since: win.since,
      before: win.before,
      filters,
      force,
    });
  };

  if (!summary) {
    if (dayCount < 2) return null; // a single article doesn't need a day summary
    return (
      <div className={styles.row}>
        <Hint title={isGenerating ? "Summarizing…" : `Summarize ${label === "Today" ? "today's" : "this day's"} articles with AI`}>
          <button
            type="button"
            className={styles.generateBtn}
            disabled={isGenerating}
            onClick={(e) => {
              e.stopPropagation();
              handleGenerate(false);
            }}
            aria-label={isGenerating ? "Summarizing…" : "Summarize day"}
          >
            {isGenerating ? (
              <span className={styles.spinner} aria-hidden />
            ) : (
              <IconSparkles stroke={1.75} aria-hidden />
            )}
            {/* The text label stays next to the icon: an icon alone reads as decoration, and this button is how visitors discover the feature. */}
            <span className={styles.generateLabel}>
              {isGenerating ? "Summarizing…" : label === "Today" ? "Summarize today" : "Summarize day"}
            </span>
          </button>
        </Hint>
        {errorMessage && <span className={styles.error}>{errorMessage}</span>}
      </div>
    );
  }

  const hasMore = tldrOnly(summary).length < summary.trim().length;
  const minutes = Math.max(1, Math.round(words / 230));
  const sectionId = (slug: string) => `day-summary-${dayKey}-${slug}`;

  // Shared by entity mentions in the text and entries in the entity column: hover opens the profile popover (300ms, as in the reader), click opens the profile.
  const entityAnchorProps = (href: string) => ({
    onMouseEnter: (e: MouseEvent<HTMLElement>) => {
      const el = e.currentTarget;
      if (hoverTimer.current) clearTimeout(hoverTimer.current);
      hoverTimer.current = setTimeout(() => openPopoverFor(href, el, true), 300);
    },
    onMouseLeave: () => {
      if (hoverTimer.current) {
        clearTimeout(hoverTimer.current);
        hoverTimer.current = null;
      }
    },
    onClick: (e: MouseEvent<HTMLAnchorElement>) => {
      e.stopPropagation();
      if (e.metaKey || e.ctrlKey || e.shiftKey || e.altKey || e.button !== 0) return;
      e.preventDefault();
      navigate(href);
    },
  });

  const showRail = showFull;

  return (
    <div className={styles.panel}>
      {isGenerating && <div className={styles.panelMeta}>Regenerating…</div>}
      {/* Offscreen full-summary render — extraction source for read-aloud so we speak the whole summary even when the visible body shows only the TL;DR. */}
      <div ref={fullBodyRef} aria-hidden style={{ display: "none" }}>
        <Markdown remarkPlugins={remarkPlugins}>{summary}</Markdown>
      </div>
      <div className={styles.columns}>
        <div ref={bodyRef} className={styles.body} data-untrusted-content="">
          <Markdown
            remarkPlugins={remarkPlugins}
            components={{
              h2: ({ node, children, ...rest }) => {
                const text = hastText(node);
                // The panel label already says what this is; a "TL;DR" heading above the first paragraph repeats it.
                if (isTldrHeading(text)) return null;
                return (
                  <h2 {...rest} id={sectionId(slugify(text))}>
                    {children}
                  </h2>
                );
              },
              a: ({ href, children, ...rest }) => {
                const entityType = entityTypeFromHref(href);
                if (entityType && href) {
                  const color = ENTITY_COLOR_MAP[entityType];
                  return (
                    <a
                      {...rest}
                      href={href}
                      className={styles.entityLink}
                      style={color ? { textDecorationColor: `color-mix(in srgb, ${color} 80%, transparent)` } : undefined}
                      {...entityAnchorProps(href)}
                    >
                      {children}
                    </a>
                  );
                }
                const isInternal = !!href && href.startsWith("/") && !href.startsWith("//");
                return (
                  <a
                    {...rest}
                    href={href}
                    target={isInternal ? undefined : "_blank"}
                    rel={isInternal ? undefined : "noopener noreferrer"}
                    className={styles.articleLink}
                    onClick={(e) => {
                      e.stopPropagation();
                      if (isInternal && href) {
                        e.preventDefault();
                        navigate(href);
                      }
                    }}
                  >
                    {children}
                  </a>
                );
              },
            }}
          >
            {showFull ? summary : tldrOnly(summary)}
          </Markdown>
        </div>
        {showRail && (
          <aside className={styles.rail} aria-label="In this summary">
            <div className={styles.railActions}>
              <button
                type="button"
                className={styles.headerBtn}
                aria-expanded={true}
                onClick={(e) => {
                  e.stopPropagation();
                  setShowFull(false);
                }}
              >
                Close
              </button>
              {readAloudAvailable && (
                <button
                  type="button"
                  className={styles.headerBtn}
                  aria-pressed={isSpeaking}
                  onClick={(e) => {
                    e.stopPropagation();
                    void handleListen();
                  }}
                >
                  <IconVolume2 stroke={1.75} aria-hidden />
                  {isSpeaking ? "Stop" : tts.isPreparing ? "Generating…" : "Listen"}
                </button>
              )}
              <RowMenu
                name="AI summary"
                disabled={isGenerating}
                items={[{ label: "Regenerate (uses tokens)", onClick: () => handleGenerate(true) }]}
              />
            </div>
            {sections.length > 0 && (
              <nav className={styles.railSections} aria-label="Summary sections">
                <div className={styles.railGroupLabel}>Sections</div>
                {sections.map((sec) => (
                  <button
                    key={sec.slug}
                    type="button"
                    className={styles.railSection}
                    onClick={(e) => {
                      e.stopPropagation();
                      document.getElementById(sectionId(sec.slug))?.scrollIntoView({ behavior: "smooth", block: "start" });
                    }}
                  >
                    {sec.title} · {sec.count}
                  </button>
                ))}
              </nav>
            )}
            {railGroups.length > 0 && (
              <>
                <div className={styles.railTitle}>In this summary</div>
                <div className={styles.railHint}>Count is how often each one is mentioned.</div>
                {railGroups.map((g) => {
                  const collapsible = g.type === "country" && g.items.length > 1;
                  return (
                    <div key={g.type} className={styles.railGroup}>
                      <div className={styles.railGroupLabel}>{g.label}</div>
                      {collapsible && !countriesOpen ? (
                        <button
                          type="button"
                          className={styles.railItem}
                          aria-expanded={false}
                          onClick={(e) => {
                            e.stopPropagation();
                            setCountriesOpen(true);
                          }}
                        >
                          <span className={styles.railDot} style={{ background: ENTITY_COLOR_MAP.country }} aria-hidden />
                          <span className={styles.railName}>{g.items.length} countries</span>
                          <span className={styles.railCount}>{g.total}</span>
                        </button>
                      ) : (
                        g.items.map((it) => {
                          const slug = entityTypeFromHref(it.href);
                          const cve = it.entity.cveMeta;
                          return (
                            <a key={it.href} href={it.href} className={styles.railItem} {...entityAnchorProps(it.href)}>
                              <span
                                className={styles.railDot}
                                style={{ background: (slug && ENTITY_COLOR_MAP[slug]) || "currentColor" }}
                                aria-hidden
                              />
                              <span className={styles.railName}>{it.label}</span>
                              {cve?.is_kev && <span className={styles.railKev}>KEV</span>}
                              <span className={styles.railCount}>{it.count}</span>
                            </a>
                          );
                        })
                      )}
                    </div>
                  );
                })}
              </>
            )}
          </aside>
        )}
      </div>
      {hasMore && !showFull && (
        <div className={styles.panelFooter}>
          <button
            type="button"
            className={styles.footerBtn}
            aria-expanded={false}
            onClick={(e) => {
              e.stopPropagation();
              setShowFull(true);
            }}
          >
            <span className={styles.nowrap}>Read the full summary ·</span>{" "}
            <span className={styles.nowrap}>about {minutes} min</span>
          </button>
        </div>
      )}
      {errorMessage && <div className={styles.error}>{errorMessage}</div>}
      {popover && (
        <EntityPopover
          entity={popover.entity}
          x={popover.x}
          y={popover.y}
          onClose={() => setPopover(null)}
          hoverAnchor={popover.anchor}
          onNavigate={() => {
            const { entity } = popover;
            setPopover(null);
            openEntityPanel(entity.type as EntityType, entity.id, entity.value);
          }}
        />
      )}
      <SummarySelectionMenu containerRef={bodyRef} />
    </div>
  );
}
