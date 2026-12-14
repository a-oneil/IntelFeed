import { IconArrowLeft, IconDotsVertical, IconDownload, IconExternalLink, IconLogin, IconPin, IconSearch, IconVolume, IconX } from "@tabler/icons-react";
import { useReadingPrefs } from "@/hooks/useReadingPrefs";
import { useAuthStore } from "@/stores/authStore";
import { useState, useMemo, useRef } from "react";
import { Link } from "react-router-dom";
import { SafeHTML } from "@/components/SafeHTML";
import { FindInArticle } from "@/components/FindInArticle";
import { ReaderTypography } from "@/components/ReaderTypography";
import { Hint } from "@/components/primitives";
import { SpeechHighlighter } from "@/components/SpeechHighlighter";
import { ToolbarDropdown, DropdownItem } from "@/components/ToolbarDropdown";
import { InlineEntityHighlighter, type HighlightEntity, type HighlightEntityMeta } from "@/components/InlineEntityHighlighter";
import { actorMeta, malwareMeta, vendorMeta, productMeta, toolMeta, countryMeta, mitigationMeta } from "@/utils/entityPopoverMeta";
import { GlossaryTooltip } from "@/components/GlossaryTooltip";
import { IntelFeedLogo } from "@/components/IntelFeedLogo";
import WorkbenchPanel from "@/components/WorkbenchPanel";
import EntryAIPanel from "@/components/EntryAIPanel";
import type { RunTaskResult } from "@/components/AIAnalysisSection";
import { useUIStore } from "@/stores/uiStore";
import { usePlayerStore } from "@/stores/playerStore";
import { useTts } from "@/hooks/useTts";
import { formatDateTime } from "@/utils/formatDate";
import { extractSpeechParagraphs } from "@/utils/speechPreprocess";
import { toast } from "sonner";
import readerStyles from "@/components/EntryReader.module.css";
import { Chip } from "@/components/primitives/Chip";
import { type SharedEntryData } from "@/hooks/useShared";
import styles from "./SharedEntryPage.module.css";

// --- Client-side export helpers (no auth needed, data already loaded) ---

function downloadFile(content: string, filename: string, mime: string) {
  const blob = new Blob([content], { type: mime });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  a.click();
  URL.revokeObjectURL(url);
}

function stripHtml(html: string): string {
  return new DOMParser().parseFromString(html, "text/html").body.textContent || "";
}

function entryToMarkdown(entry: SharedEntryData): string {
  const lines: string[] = [];
  lines.push(`# ${entry.title}\n`);
  const meta: string[] = [];
  if (entry.feed_title) meta.push(`**Source:** ${entry.feed_title}`);
  if (entry.author) meta.push(`**Author:** ${entry.author}`);
  if (entry.published_at) meta.push(`**Published:** ${new Date(entry.published_at).toLocaleDateString()}`);
  if (entry.url) meta.push(`**URL:** ${entry.url}`);
  if (meta.length) lines.push(meta.join(" | ") + "\n");
  lines.push("---\n");
  if (entry.content_text) {
    lines.push(entry.content_text + "\n");
  } else if (entry.content_html) {
    lines.push(stripHtml(entry.content_html) + "\n");
  } else if (entry.summary) {
    lines.push(entry.summary + "\n");
  }
  if (entry.notes.length > 0) {
    lines.push("\n---\n\n## Analyst Notes\n");
    for (const note of entry.notes) {
      lines.push(`### ${note.title}${note.is_pinned ? " (pinned)" : ""}\n`);
      lines.push((note.content_markdown || stripHtml(note.content_html || "")) + "\n");
    }
  }
  return lines.join("\n");
}

function intelToMarkdown(entry: SharedEntryData): string {
  const lines: string[] = [];
  lines.push(`# Intelligence: ${entry.title}\n`);
  if (entry.ttps.length) {
    lines.push("## MITRE ATT&CK TTPs\n");
    lines.push("| Technique | Name | Tactic |");
    lines.push("|-----------|------|--------|");
    for (const t of entry.ttps) lines.push(`| ${t.technique_id} | ${t.technique_name} | ${t.tactic || ""} |`);
    lines.push("");
  }
  if (entry.cves.length) {
    lines.push("## CVEs\n");
    lines.push("| CVE | CVSS | Severity | Priority |");
    lines.push("|-----|------|----------|----------|");
    for (const c of entry.cves) lines.push(`| ${c.cve_id} | ${c.cvss_score ?? ""} | ${c.severity || ""} | ${c.priority || ""} |`);
    lines.push("");
  }
  if (entry.threat_actors.length) {
    lines.push("## Threat Actors\n");
    for (const a of entry.threat_actors) {
      lines.push(`- **${a.name}**${a.country ? ` (${a.country})` : ""}${a.motivation ? ` — ${a.motivation}` : ""}${a.aliases.length ? ` aka ${a.aliases.join(", ")}` : ""}`);
    }
    lines.push("");
  }
  if (entry.malware.length) {
    lines.push("## Malware\n");
    for (const m of entry.malware) {
      lines.push(`- **${m.name}**${m.malware_type ? ` (${m.malware_type})` : ""}${m.aliases.length ? ` aka ${m.aliases.join(", ")}` : ""}`);
    }
    lines.push("");
  }
  if (entry.countries.length) {
    lines.push("## Countries\n");
    for (const c of entry.countries) lines.push(`- ${c.iso_code || ""} ${c.name}${c.role ? ` — ${c.role}` : ""}`);
    lines.push("");
  }
  if (entry.mitigations.length) {
    lines.push("## Mitigations\n");
    for (const m of entry.mitigations) lines.push(`- ${m.mitre_id || ""} ${m.name}`);
    lines.push("");
  }
  if (entry.tools.length) {
    lines.push("## Tools\n");
    for (const t of entry.tools) lines.push(`- **${t.name}**${t.tool_type ? ` (${t.tool_type})` : ""}`);
    lines.push("");
  }
  if (entry.vendors?.length) {
    lines.push("## Vendors\n");
    for (const v of entry.vendors) lines.push(`- **${v.name}**${v.vendor_type ? ` (${v.vendor_type})` : ""}`);
    lines.push("");
  }
  if (entry.products?.length) {
    lines.push("## Products\n");
    for (const p of entry.products) lines.push(`- **${p.name}**${p.product_type ? ` (${p.product_type})` : ""}${p.vendor_name ? ` by ${p.vendor_name}` : ""}`);
    lines.push("");
  }
  if (entry.detection_rules.length) {
    lines.push("## Detection Rules\n");
    for (const r of entry.detection_rules) {
      lines.push(`### ${r.title} (${r.rule_type.replace(/_/g, " ").toUpperCase()})\n`);
      lines.push("```");
      lines.push(r.rule_content);
      lines.push("```\n");
    }
  }
  return lines.join("\n");
}

function intelToCsv(entry: SharedEntryData): string {
  const rows: string[][] = [["Type", "ID", "Name", "Details"]];
  for (const t of entry.ttps) rows.push(["TTP", t.technique_id, t.technique_name, t.tactic || ""]);
  for (const c of entry.cves) rows.push(["CVE", c.cve_id, c.severity || "", `CVSS ${c.cvss_score ?? ""}`]);
  for (const a of entry.threat_actors) rows.push(["Threat Actor", "", a.name, a.country || ""]);
  for (const m of entry.malware) rows.push(["Malware", "", m.name, m.malware_type || ""]);
  for (const c of entry.countries) rows.push(["Country", c.iso_code || "", c.name, c.role || ""]);
  for (const m of entry.mitigations) rows.push(["Mitigation", m.mitre_id || "", m.name, ""]);
  for (const t of entry.tools) rows.push(["Tool", "", t.name, t.tool_type || ""]);
  for (const v of (entry.vendors || [])) rows.push(["Vendor", "", v.name, v.vendor_type || ""]);
  for (const p of (entry.products || [])) rows.push(["Product", "", p.name, p.product_type || ""]);
  for (const r of entry.detection_rules) rows.push(["Detection Rule", r.rule_type, r.title, r.severity || ""]);
  return rows.map((r) => r.map((c) => `"${c.replace(/"/g, '""')}"`).join(",")).join("\n");
}

function SharedQuickExportBar({ entry }: { entry: SharedEntryData }) {
  const [flash, setFlash] = useState<string | null>(null);
  const showFlash = (msg: string) => { setFlash(msg); setTimeout(() => setFlash(null), 2000); };

  const handleExport = (format: "csv" | "markdown" | "clipboard") => {
    const safeTitle = entry.title.slice(0, 50).replace(/[/\\]/g, "-");
    if (format === "csv") {
      downloadFile(intelToCsv(entry), `${safeTitle}-intel.csv`, "text/csv");
      showFlash("Downloaded");
    } else if (format === "markdown") {
      downloadFile(intelToMarkdown(entry), `${safeTitle}-intel.md`, "text/markdown");
      showFlash("Downloaded");
    } else {
      navigator.clipboard.writeText(intelToMarkdown(entry));
      showFlash("Copied!");
    }
  };

  return (
    <div className={styles.quickExportBar}>
      <span className={styles.quickExportLabel}>Export:</span>
      {(["csv", "markdown", "clipboard"] as const).map((fmt) => (
        <button key={fmt} className={styles.quickExportBtn} onClick={() => handleExport(fmt)}>
          {fmt === "clipboard" ? "Clipboard" : fmt.toUpperCase()}
        </button>
      ))}
      {flash && <span className={styles.quickExportFlash}>{flash}</span>}
    </div>
  );
}

export type AskAgentFn = (
  question: string,
  history: Array<{ role: string; content: string }>,
) => Promise<{ answer: string; remaining_today?: number | null }>;

interface SharedArticleViewProps {
  entry: SharedEntryData;
  /** The chip beside the logo: "Shared Article", or "Shared Story" for a story's member article. */
  badge: string;
  /** API path the article's read-aloud routes hang off (`/shared/<token>` for an article link). */
  ttsShareBase: string;
  /** A link above the title, back to the page this article was opened from. */
  backLink?: { to: string; label: string };
  /** Runs an AI task through the share link. Without it the AI panel shows saved results only. */
  aiRunTaskFn?: (taskName: string) => Promise<RunTaskResult>;
  /** Answers Ask Agent through the share link. Without it the AI panel has no Ask Agent. */
  aiAskAgentFn?: AskAgentFn;
}

/** The public article view: the shared article's body with the reader's toolbar, Intel / AI / Notes side panel, read-aloud and exports. Used by an article share link and by each member article of a story share link. */
export function SharedArticleView({ entry, badge, ttsShareBase, backLink, aiRunTaskFn, aiAskAgentFn }: SharedArticleViewProps) {
  const [showFind, setShowFind] = useState(false);
  const [showSidePanel, setShowSidePanel] = useState(false);
  const [sharedPanelTab, setSharedPanelTab] = useState<"intel" | "ai" | "notes">("intel");
  const articleContentRef = useRef<HTMLDivElement>(null);
  const articleHeaderRef = useRef<HTMLElement>(null);
  const { reader_font_size: readerFontSize, reader_line_height: readerLineHeight, reader_max_width: readerMaxWidth } = useReadingPrefs();
  // Reader settings are saved to the account, so a visitor with no account gets no Aa menu.
  const signedIn = useAuthStore((s) => s.user != null);
  const sidePanelWidth = useUIStore((s) => s.sidePanelWidth);
  const playSpeech = usePlayerStore((s) => s.playSpeech);
  const stopSpeech = usePlayerStore((s) => s.stopSpeech);
  const stopAudio = usePlayerStore((s) => s.stop);
  const speechTrack = usePlayerStore((s) => s.speechTrack);
  const currentTrack = usePlayerStore((s) => s.currentTrack);
  const playerMode = usePlayerStore((s) => s.mode);
  const playerIsPlaying = usePlayerStore((s) => s.isPlaying);
  const readAloudEngine = useUIStore((s) => s.readAloudEngine);
  const tts = useTts({ shareBase: ttsShareBase });

  const articleBodyStyle = useMemo<React.CSSProperties>(() => ({
    fontSize: `${readerFontSize}px`,
    lineHeight: readerLineHeight,
    maxWidth: readerMaxWidth === 0 ? "none" : `${readerMaxWidth}px`,
  }), [readerFontSize, readerLineHeight, readerMaxWidth]);

  const articlePaneStyle = useMemo<React.CSSProperties>(() => ({
    ["--reader-col-width" as string]: readerMaxWidth === 0 ? "none" : `${readerMaxWidth + 64}px`,
    ["--reader-col-inner" as string]: readerMaxWidth === 0 ? "none" : `${readerMaxWidth}px`,
  }), [readerMaxWidth]);

  const highlightEntities = useMemo<HighlightEntity[]>(() => {
    if (!entry) return [];
    const entities: HighlightEntity[] = [];
    for (const cve of entry.cves) {
      entities.push({
        id: cve.id, type: "cve", value: cve.cve_id,
        cveMeta: {
          cvss_score: cve.cvss_score, severity: cve.severity,
          description: cve.description, exploit_status: cve.exploit_status,
          first_seen_at: cve.first_seen_at, article_count: cve.article_count,
          epss_score: cve.epss_score, is_kev: cve.is_kev,
          github_poc_count: cve.github_poc_count,
          metasploit_module: cve.metasploit_module, risk_tier: cve.risk_tier,
        },
      });
    }
    for (const ttp of entry.ttps) {
      const ttpMeta = {
        technique_id: ttp.technique_id, technique_name: ttp.technique_name,
        tactic: ttp.tactic, description: ttp.description,
        article_count: ttp.article_count, first_seen_at: ttp.first_seen_at,
      };
      if (ttp.technique_id) entities.push({ id: ttp.id, type: "ttp", value: ttp.technique_id, ttpMeta });
      if (ttp.technique_name) entities.push({ id: ttp.id, type: "ttp", value: ttp.technique_name, ttpMeta });
    }
    // Prefer matched_names (the exact text the backend matched, with word-boundary checks). Fall back to name + aliases when none are recorded.
    const pushFor = <T extends { id: string; name: string; aliases?: string[] | null; matched_names?: string[] | null }>(
      type: HighlightEntity["type"],
      item: T,
      meta?: HighlightEntityMeta,
    ) => {
      if (item.matched_names && item.matched_names.length > 0) {
        for (const value of item.matched_names) {
          entities.push({ id: item.id, type, value, meta });
        }
        return;
      }
      entities.push({ id: item.id, type, value: item.name, meta });
      for (const alias of item.aliases ?? []) {
        entities.push({ id: item.id, type, value: alias, meta });
      }
    };
    for (const actor of entry.threat_actors) pushFor("threat_actor", actor, actorMeta(actor));
    for (const m of entry.malware) pushFor("malware", m, malwareMeta(m));
    for (const c of entry.countries) pushFor("country", c, countryMeta(c));
    for (const v of entry.vendors ?? []) pushFor("vendor", v, vendorMeta(v));
    for (const p of entry.products ?? []) pushFor("product", p, productMeta(p));
    for (const t of entry.tools ?? []) pushFor("tool", t, toolMeta(t));
    for (const m of entry.mitigations ?? []) {
      const meta = mitigationMeta(m);
      if (m.name) entities.push({ id: m.id, type: "mitigation", value: m.name, meta });
      if (m.mitre_id) entities.push({ id: m.id, type: "mitigation", value: m.mitre_id, meta });
    }
    return entities;
  }, [entry]);

  const glossaryTermsForHighlight = useMemo(
    () => entry?.glossary_matches?.map((m) => ({
      id: m.term.id,
      name: m.term.name,
      category: m.term.category,
      search_terms: m.term.search_terms,
    })) ?? [],
    [entry],
  );

  const glossaryMatches = useMemo(
    () => entry?.glossary_matches?.map((m) => ({
      term: {
        ...m.term,
        maturity: null, long_description: null, technologies: [],
        is_system: false, created_by: null, created_at: "", updated_at: "",
      },
      match_count: m.match_count,
    })) ?? [],
    [entry],
  );

  // WorkbenchPanel preloaded data (entity arrays already use the API types; detection_rules keeps a narrow shared shape, so it still needs a cast)
  const preloadedData = useMemo(() => {
    if (!entry) return undefined;
    return {
      ttps: entry.ttps,
      cves: entry.cves,
      actors: entry.threat_actors,
      malware: entry.malware,
      countries: entry.countries,
      mitigations: entry.mitigations,
      tools: entry.tools,
      vendors: entry.vendors,
      products: entry.products,
      rules: entry.detection_rules as unknown as import("@/api/types").DetectionRule[],
      urls: entry.referenced_urls || [],
    };
  }, [entry]);

  // AI tasks from shared response
  const aiTasks = useMemo(
    () => (entry?.ai_tasks || []) as unknown as import("@/api/types").AITask[],
    [entry],
  );

  // AI results that already ran: build the set of completed task names and the static results array
  const aiCompletedTasks = useMemo(
    () => new Set((entry?.ai_results || []).map((r) => r.task_name).filter(Boolean) as string[]),
    [entry],
  );

  const aiStaticResults = useMemo(
    () => (entry?.ai_results || []) as unknown as import("@/api/types").AIResult[],
    [entry],
  );

  const readTime = entry.word_count ? Math.max(1, Math.round(entry.word_count / 238)) : null;
  const hasNotes = !!entry.notes && entry.notes.length > 0;
  const activeTab = sharedPanelTab === "notes" && !hasNotes ? "intel" : sharedPanelTab;
  const openPanelTab = (tab: "intel" | "ai" | "notes") => {
    if (showSidePanel && activeTab === tab) setShowSidePanel(false);
    else { setSharedPanelTab(tab); setShowSidePanel(true); }
  };
  const isSpeechActive = playerMode === "speech" && !!speechTrack && playerIsPlaying;
  const isSpeechForThisEntry = isSpeechActive && speechTrack?.entryId === entry.id;
  const isTtsForThisEntry =
    playerMode === "audio" && currentTrack?.kind === "tts" && currentTrack?.entryId === entry.id;
  const isReadingThisEntry = isSpeechForThisEntry || isTtsForThisEntry;

  const getArticleParagraphs = () => {
    return extractSpeechParagraphs(articleContentRef.current, entry.title);
  };

  return (
    <div className={styles.page}>
      <div className={readerStyles.readerContainer}>
        <article className={readerStyles.articlePane} style={articlePaneStyle}>
          {/* Top bar — matches EntryReader toolbar */}
          <div className={`${readerStyles.topBar} ${styles.topBar}`}>
            <a className={styles.brand} href="/" title="Go to IntelFeed" aria-label="Go to IntelFeed">
              <IntelFeedLogo size={18} className={styles.brandLogo} />
              <span>
                Intel<span className={styles.brandAccent}>Feed</span>
              </span>
            </a>
            <Chip className={styles.sharedBadge}>{badge}</Chip>
            <div className={readerStyles.topBarActions}>
              <button
                className={`${readerStyles.labelBtn} ${showSidePanel && activeTab === "intel" ? readerStyles.labelBtnActive : ""}`}
                onClick={() => openPanelTab("intel")}
                title="Toggle intel panel"
              >
                Intel
              </button>
              <button
                className={`${readerStyles.labelBtn} ${showSidePanel && activeTab === "ai" ? readerStyles.labelBtnActive : ""}`}
                onClick={() => openPanelTab("ai")}
                title="Toggle AI panel"
              >
                AI
              </button>
              {hasNotes && (
                <button
                  className={`${readerStyles.labelBtn} ${showSidePanel && activeTab === "notes" ? readerStyles.labelBtnActive : ""}`}
                  onClick={() => openPanelTab("notes")}
                  title="Toggle notes panel"
                >
                  Notes
                </button>
              )}
              <div className={readerStyles.topBarDivider} />
              {signedIn && <ReaderTypography />}
              <ToolbarDropdown
                label="More"
                icon={
                  <IconDotsVertical size={14} stroke={1.75} aria-hidden />
                }
              >
                <DropdownItem
                  icon={<IconDownload size={14} stroke={1.75} aria-hidden />}
                  label="Export article"
                  onClick={() => {
                    if (!entry) return;
                    const safeTitle = entry.title.slice(0, 50).replace(/[/\\]/g, "-");
                    downloadFile(entryToMarkdown(entry), `${safeTitle}.md`, "text/markdown");
                    toast.success("Article exported");
                  }}
                />
                <DropdownItem
                  icon={<IconSearch size={14} stroke={1.75} aria-hidden />}
                  label="Find in article"
                  shortcut="⌘F"
                  active={showFind}
                  onClick={() => setShowFind((v) => !v)}
                />
                {(readAloudEngine === "server" || "speechSynthesis" in window) && (
                  <DropdownItem
                    icon={<IconVolume size={14} stroke={1.75} aria-hidden />}
                    label={isReadingThisEntry ? "Stop reading" : tts.isPreparing ? "Generating audio…" : "Read aloud"}
                    active={isReadingThisEntry}
                    onClick={async () => {
                      if (isReadingThisEntry) {
                        if (isTtsForThisEntry) stopAudio();
                        else stopSpeech();
                        return;
                      }
                      const speakViaBrowser = () =>
                        playSpeech({
                          entryId: entry.id,
                          title: entry.title,
                          feedTitle: entry.feed_title || "",
                          paragraphs: getArticleParagraphs(),
                        });
                      if (readAloudEngine === "server") {
                        const ok = await tts.start({
                          source: "entry",
                          id: entry.id,
                          track: {
                            entryId: entry.id,
                            title: entry.title,
                            feedTitle: entry.feed_title || "",
                            thumbnailUrl: entry.image_url ?? null,
                          },
                        });
                        if (ok !== false) return;
                        if ("speechSynthesis" in window) speakViaBrowser();
                        else toast.error("Read-aloud audio is unavailable right now.");
                        return;
                      }
                      speakViaBrowser();
                    }}
                  />
                )}
                {entry.url && (
                  <DropdownItem
                    icon={<IconExternalLink size={14} stroke={1.75} aria-hidden />}
                    label="Open original"
                    href={entry.url}
                  />
                )}
                <DropdownItem
                  icon={<IconLogin size={14} stroke={1.75} aria-hidden />}
                  label="Open in IntelFeed"
                  href={`/?entry=${entry.id}`}
                />
              </ToolbarDropdown>
            </div>
          </div>

          {showFind && (
            <FindInArticle containerRef={articleContentRef} onClose={() => setShowFind(false)} />
          )}

          {backLink && (
            <Link className={styles.backLink} to={backLink.to}>
              <IconArrowLeft size={14} stroke={1.75} aria-hidden /> {backLink.label}
            </Link>
          )}

          {/* Article header — matches EntryReader */}
          <header className={readerStyles.header} ref={articleHeaderRef}>
            <div className={readerStyles.meta}>
              {entry.feed_title && <span className={readerStyles.feedName}>{entry.feed_title}</span>}
              {entry.published_at && <span className={readerStyles.date}>{formatDateTime(entry.published_at)}</span>}
            </div>
            <h1 className={readerStyles.title}>{entry.title}</h1>
            <div className={readerStyles.byline}>
              {entry.author && <span>By {entry.author}</span>}
              {readTime && <span>{readTime} min read</span>}
            </div>
          </header>

          {/* Article content */}
          <div className={`${readerStyles.content} ${isSpeechForThisEntry ? readerStyles.speechActive : ""}`} ref={articleContentRef}>
            {entry.content_html ? (
              <SafeHTML html={entry.content_html} className={readerStyles.articleBody} style={articleBodyStyle} glossaryTerms={glossaryTermsForHighlight} />
            ) : entry.summary ? (
              <SafeHTML html={`<p>${entry.summary}</p>`} className={readerStyles.articleBody} style={articleBodyStyle} glossaryTerms={glossaryTermsForHighlight} />
            ) : (
              <p className={readerStyles.noContent}>
                No content available.{" "}
                {entry.url && <a href={entry.url} target="_blank" rel="noopener noreferrer">Open original article</a>}
              </p>
            )}
            {glossaryMatches.length > 0 && (
              <GlossaryTooltip containerRef={articleContentRef} matches={glossaryMatches} />
            )}
            <InlineEntityHighlighter
              containerRef={articleContentRef}
              entities={highlightEntities}
              enabled={true}
              disableNavigation={true}
            />
            <SpeechHighlighter
              entryId={entry.id}
              hasTitle={!!entry.title}
              headerRef={articleHeaderRef}
              contentRef={articleContentRef}
            />
          </div>
        </article>

        {/* Side panel — content driven by the Intel / AI / Notes header buttons */}
        {showSidePanel && (
          <div className={readerStyles.sidePanel} style={{ width: sidePanelWidth }}>
            <div className={readerStyles.sidePanelHeader}>
              <span className={readerStyles.sidePanelTitle}>
                {activeTab === "intel" ? "Intel" : activeTab === "ai" ? "AI" : "Notes"}
              </span>
              <div className={readerStyles.sidePanelHeaderActions}>
                <Hint title="Close panel">
                  <button className={readerStyles.sidePanelClose} onClick={() => setShowSidePanel(false)} aria-label="Close panel">
                    <IconX size={14} stroke={1.75} aria-hidden />
                  </button>
                </Hint>
              </div>
            </div>
            <div className={readerStyles.sidePanelContent}>
              {activeTab === "intel" && (
                <>
                  <SharedQuickExportBar entry={entry} />
                  <WorkbenchPanel
                    entryId={entry.id}
                    entryTitle={entry.title}
                    readOnly={true}
                    preloadedData={preloadedData}
                  />
                </>
              )}
              {activeTab === "ai" && (
                <EntryAIPanel
                  entryId={entry.id}
                  entryTitle={entry.title}
                  readOnly={true}
                  aiTasks={aiTasks}
                  aiRunTaskFn={aiRunTaskFn}
                  aiCompletedTasks={aiCompletedTasks}
                  aiStaticResults={aiStaticResults}
                  aiAskAgentFn={aiAskAgentFn}
                />
              )}
              {activeTab === "notes" && hasNotes && (
                <div className={styles.sharedNotes}>
                  <div className={styles.sharedNotesTitle}>Analyst Notes</div>
                  {entry.notes.map((note) => (
                    <div key={note.id} className={styles.sharedNoteCard}>
                      <div className={styles.sharedNoteName}>
                        {note.is_pinned && <IconPin size={12} stroke={2} aria-hidden style={{ marginRight: "0.25rem" }} />}
                        {note.title}
                      </div>
                      {note.content_html ? (
                        <SafeHTML html={note.content_html} className={styles.sharedNoteBody} />
                      ) : note.content_markdown ? (
                        <div className={styles.sharedNoteBody}>{note.content_markdown}</div>
                      ) : null}
                      {note.tags.length > 0 && (
                        <div className={styles.sharedNoteTags}>
                          {note.tags.map((t) => (
                            <Chip key={t} pill truncate>
                              {t}
                            </Chip>
                          ))}
                        </div>
                      )}
                    </div>
                  ))}
                </div>
              )}
            </div>
          </div>
        )}
      </div>
    </div>
  );
}
