import { IconChevronDown, IconChevronRight } from "@tabler/icons-react";
import { useMemo, useState } from "react";
import type { StoryThreadDetail, ThreadMember } from "@/api/types";
import { Segmented } from "@/components/primitives";
import { formatDate } from "@/utils/formatDate";
import {
  byOutlet,
  byStrength,
  coverageWeeks,
  echoesByOriginal,
  joinedSince,
  membersByWeek,
  weekLabel,
} from "@/utils/storyReader";
import { ScoreMark } from "./EntryIntelLine";
import styles from "./ThreadReader.module.css";

const KIND_LABEL: Record<string, string> = {
  first_disclosure: "First disclosure",
  new_tradecraft: "New technique",
  peak: "Peak coverage",
  update: "Update",
};

const plural = (n: number, one: string, many: string) => `${n} ${n === 1 ? one : many}`;

/** A score in the row's fixed first column, or an empty cell so titles stay aligned. A stored 0 means no signal fired, which reads as no score. */
function ScoreCell({ score }: { score: number | null }) {
  return <span className={styles.scoreCell}>{score ? <ScoreMark score={score} /> : null}</span>;
}

interface SectionProps {
  thread: StoryThreadDetail;
  onOpen: (entryId: string) => void;
}

/** The unread articles, strongest first, ahead of everything else on the page. Nothing renders once the story is read. */
export function StoryNewForYou({ thread, onOpen }: SectionProps) {
  const unread = useMemo(
    () => byStrength(thread.members.filter((m) => m.role !== "echo" && !m.is_read)),
    [thread.members],
  );
  const afterTimeline = useMemo(
    () => new Set(joinedSince(thread.members, thread.narrated_at).map((m) => m.entry_id)),
    [thread.members, thread.narrated_at],
  );
  if (unread.length === 0) return null;
  const total = thread.members.filter((m) => m.role !== "echo").length;

  return (
    <section className={styles.fresh} id="story-new">
      <div className={styles.sectionHead}>
        <h2 className={`${styles.sectionTitle} ${styles.freshTitle}`}>New for you</h2>
        <span className={styles.sectionNote}>
          {unread.length} unread of {plural(total, "article", "articles")}
        </span>
      </div>
      <ul className={styles.memberList}>
        {unread.map((m) => (
          <li key={m.entry_id}>
            <button className={`${styles.member} ${styles.freshRow}`} onClick={() => onOpen(m.entry_id)}>
              <ScoreCell score={m.priority_score} />
              <span className={styles.memberText}>
                <span className={styles.memberTitle}>{m.title}</span>
                <span className={styles.memberMeta}>
                  {m.source ?? m.feed_title} · {formatDate(m.published_at)}
                  {afterTimeline.has(m.entry_id) && " · joined after the timeline was written"}
                </span>
              </span>
            </button>
          </li>
        ))}
      </ul>
    </section>
  );
}

const BAR_MAX_PX = 56;

export function StoryTimeline({ thread, onOpen, showUnread }: SectionProps & { showUnread: boolean }) {
  const weeks = useMemo(() => coverageWeeks(thread.members, thread.beats), [thread.members, thread.beats]);
  const byId = useMemo(() => new Map(thread.members.map((m) => [m.entry_id, m])), [thread.members]);
  const peak = Math.max(1, ...weeks.map((w) => w.count));

  return (
    <section className={styles.spine} id="story-timeline">
      <h2 className={styles.sectionTitle}>Timeline</h2>

      {/* Under three weeks the bars say nothing the dates don't. */}
      {weeks.length >= 3 && (
        <figure className={styles.weeks}>
          <figcaption className={styles.weeksCaption}>
            <span>Articles per week</span>
            <span className={styles.legend}>
              <span className={`${styles.swatch} ${styles.weekCovered}`} aria-hidden /> In the timeline
            </span>
            <span className={styles.legend}>
              <span className={styles.swatch} aria-hidden /> Not in the timeline
            </span>
          </figcaption>
          <div className={styles.weekBars} style={{ gridTemplateColumns: `repeat(${weeks.length}, minmax(0, 1fr))` }}>
            {weeks.map((w) => (
              <div
                key={w.start}
                className={styles.week}
                title={`Week of ${w.label}: ${plural(w.count, "article", "articles")}${w.hasEntry ? ", in the timeline" : ", not in the timeline"}`}
              >
                <span className={styles.weekCount}>{w.count || ""}</span>
                <span
                  className={`${styles.weekBar} ${w.hasEntry ? styles.weekCovered : ""}`}
                  style={{ height: Math.max(2, Math.round((w.count / peak) * BAR_MAX_PX)) }}
                />
                <span className={styles.weekLabel}>{w.label}</span>
              </div>
            ))}
          </div>
        </figure>
      )}

      {thread.beats.map((beat) => {
        const lead = beat.lead_entry_id ? byId.get(beat.lead_entry_id) : undefined;
        const hasUnread = showUnread && beat.entry_ids.some((id) => byId.get(id)?.is_read === false);
        return (
          <div key={beat.id} className={styles.beat}>
            <div className={styles.beatMeta}>
              <span className={styles.beatDate}>{formatDate(beat.occurred_at)}</span>
              <span className={`${styles.beatKind} ${styles[beat.kind] ?? ""}`}>{KIND_LABEL[beat.kind] ?? beat.kind}</span>
              {hasUnread && <span className={`${styles.beatKind} ${styles.freshTitle}`}>New for you</span>}
            </div>
            <button className={styles.beatHeadline} onClick={() => beat.lead_entry_id && onOpen(beat.lead_entry_id)}>
              {beat.headline}
            </button>
            {beat.body && <p className={styles.beatBody}>{beat.body}</p>}
            {lead && (
              <button className={styles.beatLead} onClick={() => onOpen(lead.entry_id)}>
                {lead.priority_score ? <ScoreMark score={lead.priority_score} /> : null}
                <span>
                  {lead.source ?? lead.feed_title}
                  {/* A by-day entry's headline is its lead article's title already. */}
                  {lead.title !== beat.headline && ` · ${lead.title}`}
                </span>
              </button>
            )}
            <EntryArticles
              articles={byStrength(
                beat.entry_ids
                  .filter((id) => id !== beat.lead_entry_id)
                  .map((id) => byId.get(id))
                  .filter((m): m is ThreadMember => !!m),
              )}
              reReports={beat.collapsed_count}
              onOpen={onOpen}
            />
          </div>
        );
      })}
    </section>
  );
}

/** The rest of a timeline entry's articles (its lead is already shown), closed until asked for, and how many re-reports the entry groups. */
function EntryArticles({
  articles,
  reReports,
  onOpen,
}: {
  articles: ThreadMember[];
  reReports: number;
  onOpen: (entryId: string) => void;
}) {
  const [open, setOpen] = useState(false);
  if (articles.length === 0 && reReports === 0) return null;
  const grouped = reReports > 0 ? `${plural(reReports, "re-report", "re-reports")} grouped` : "";
  return (
    <>
      <p className={styles.entryArticles}>
        {articles.length > 0 && (
          <button className={styles.entryArticlesToggle} onClick={() => setOpen((v) => !v)} aria-expanded={open}>
            {open ? (
              <IconChevronDown size={13} stroke={1.75} aria-hidden />
            ) : (
              <IconChevronRight size={13} stroke={1.75} aria-hidden />
            )}
            {plural(articles.length, "more article", "more articles")}
          </button>
        )}
        {articles.length > 0 && grouped && " · "}
        {grouped}
      </p>
      {open && (
        <ul className={styles.memberList}>
          {articles.map((m) => (
            <CoverageRow key={m.entry_id} member={m} echoes={[]} onOpen={onOpen} />
          ))}
        </ul>
      )}
    </>
  );
}

type CoverageSort = "newest" | "strongest" | "outlet";

const SORT_OPTIONS: { value: CoverageSort; label: string }[] = [
  { value: "newest", label: "Newest" },
  { value: "strongest", label: "Strongest" },
  { value: "outlet", label: "By outlet" },
];

// A flat sort of a long story starts with this many rows; the rest are one click away.
const FLAT_LIMIT = 25;

function CoverageRow({
  member,
  echoes,
  onOpen,
}: {
  member: ThreadMember;
  echoes: ThreadMember[];
  onOpen: (entryId: string) => void;
}) {
  const [showEchoes, setShowEchoes] = useState(false);
  return (
    <li>
      <div className={styles.memberRow}>
        <button
          className={`${styles.member} ${member.is_read ? styles.read : styles.unread}`}
          onClick={() => onOpen(member.entry_id)}
        >
          <ScoreCell score={member.priority_score} />
          <span className={styles.memberText}>
            <span className={styles.memberTitle}>{member.title}</span>
            <span className={styles.memberMeta}>
              {member.source ?? member.feed_title} · {formatDate(member.published_at)}
              {member.role === "origin" && <span className={styles.originTag}>first</span>}
              {member.role === "echo" && <span>re-report</span>}
            </span>
          </span>
          {!member.is_read && <span className={styles.unreadDot} aria-label="Unread" />}
        </button>
        {echoes.length > 0 && (
          <button className={styles.echoToggle} onClick={() => setShowEchoes((v) => !v)} aria-expanded={showEchoes}>
            +{plural(echoes.length, "re-report", "re-reports")}
          </button>
        )}
      </div>
      {showEchoes && (
        <ul className={`${styles.memberList} ${styles.echoList}`}>
          {echoes.map((e) => (
            <li key={e.entry_id}>
              <button className={`${styles.member} ${styles.read}`} onClick={() => onOpen(e.entry_id)}>
                <span className={styles.memberText}>
                  <span className={styles.memberTitle}>{e.title}</span>
                  <span className={styles.memberMeta}>
                    {e.source ?? e.feed_title} · {formatDate(e.published_at)} · {Math.round(e.similarity * 100)}% match
                  </span>
                </span>
              </button>
            </li>
          ))}
        </ul>
      )}
    </li>
  );
}

/** Every article in the story: newest first by week, or one list by strength or outlet. Re-reports sit under the article they repeat. */
export function StoryCoverage({ thread, onOpen, showUnread }: SectionProps & { showUnread: boolean }) {
  const [sort, setSort] = useState<CoverageSort>("newest");
  const [unreadOnly, setUnreadOnly] = useState(false);
  const [openWeeks, setOpenWeeks] = useState<Set<number | null>>(() => new Set());
  const [showAll, setShowAll] = useState(false);

  const echoes = useMemo(() => echoesByOriginal(thread.members), [thread.members]);
  const listed = useMemo(() => {
    const ids = new Set(thread.members.map((m) => m.entry_id));
    // A re-report whose original is gone from the story is listed as a row of its own.
    return thread.members.filter((m) => m.role !== "echo" || !m.duplicate_of_entry_id || !ids.has(m.duplicate_of_entry_id));
  }, [thread.members]);
  const unreadCount = listed.filter((m) => !m.is_read).length;
  const filtering = showUnread && unreadOnly && unreadCount > 0;
  const shown = filtering ? listed.filter((m) => !m.is_read) : listed;

  const weeks = useMemo(() => membersByWeek(shown), [shown]);
  const flat = useMemo(() => (sort === "strongest" ? byStrength(shown) : byOutlet(shown)), [sort, shown]);

  const row = (m: ThreadMember) => (
    <CoverageRow key={m.entry_id} member={m} echoes={echoes.get(m.entry_id) ?? []} onOpen={onOpen} />
  );
  const toggleWeek = (start: number | null) =>
    setOpenWeeks((prev) => {
      const next = new Set(prev);
      if (next.has(start)) next.delete(start);
      else next.add(start);
      return next;
    });

  return (
    <section className={styles.members} id="story-coverage">
      <div className={styles.sectionHead}>
        <h2 className={styles.sectionTitle}>Coverage · {plural(thread.entry_count, "article", "articles")}</h2>
        <div className={styles.coverageControls}>
          <Segmented options={SORT_OPTIONS} value={sort} onChange={setSort} label="Sort the story’s articles" size="sm" />
          {showUnread && unreadCount > 0 && (
            <button
              className={`${styles.filterBtn} ${unreadOnly ? styles.filterBtnOn : ""}`}
              onClick={() => setUnreadOnly((v) => !v)}
              aria-pressed={unreadOnly}
            >
              Unread only · {unreadCount}
            </button>
          )}
        </div>
      </div>

      {sort === "newest" ? (
        weeks.map((week) => {
          // Every week starts closed: the unread articles are already listed at the top of the page. Filtering to unread opens them, since the filter leaves only a few rows. The toggle flips the default.
          const open = filtering !== openWeeks.has(week.start);
          return (
            <div key={week.start ?? "undated"} className={styles.weekGroup}>
              <button className={styles.weekHead} onClick={() => toggleWeek(week.start)} aria-expanded={open}>
                <span className={styles.weekHeadName}>
                  {open ? (
                    <IconChevronDown size={14} stroke={1.75} aria-hidden />
                  ) : (
                    <IconChevronRight size={14} stroke={1.75} aria-hidden />
                  )}
                  {week.start == null ? "No date" : `Week of ${weekLabel(week.start)}`}
                </span>
                <span className={styles.sectionNote}>
                  {plural(week.members.length, "article", "articles")}
                  {showUnread && week.unread > 0 && ` · ${week.unread} unread`}
                </span>
              </button>
              {open && <ul className={styles.memberList}>{week.members.map(row)}</ul>}
            </div>
          );
        })
      ) : (
        <>
          <ul className={styles.memberList}>{(showAll ? flat : flat.slice(0, FLAT_LIMIT)).map(row)}</ul>
          {!showAll && flat.length > FLAT_LIMIT && (
            <button className={styles.showMore} onClick={() => setShowAll(true)}>
              Show all {flat.length}
            </button>
          )}
        </>
      )}
    </section>
  );
}

const STATUS_NOTE: Record<string, string> = { dormant: "quiet", closed: "closed" };

export function StoryRelated({ thread, onOpenThread }: { thread: StoryThreadDetail; onOpenThread: (slug: string) => void }) {
  if (thread.nearest.length === 0) return null;
  return (
    <section id="story-nearest">
      <h2 className={styles.sectionTitle}>Related stories</h2>
      <ul className={styles.nearestList}>
        {thread.nearest.map((n) => (
          <li key={n.slug}>
            <button className={styles.nearestLink} onClick={() => onOpenThread(n.slug)}>
              <span>{n.title}</span>
              <span className={styles.nearestScore}>
                {plural(n.entry_count, "article", "articles")}
                {STATUS_NOTE[n.status] && ` · ${STATUS_NOTE[n.status]}`}
              </span>
            </button>
          </li>
        ))}
      </ul>
    </section>
  );
}
