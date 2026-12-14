import { IconChevronRight } from "@tabler/icons-react";
import { useMemo, useState } from "react";
import { Link } from "react-router-dom";
import type { StoryThreadDetail, ThreadEntity } from "@/api/types";
import { useAIResults } from "@/hooks/useAI";
import { useCreateThreadNote, useThreadNotes } from "@/hooks/useNotes";
import { useThreadEntities } from "@/hooks/useThreads";
import { entityDestination } from "@/utils/entityDestination";
import { formatDate } from "@/utils/formatDate";
import { useOpenEntry } from "@/utils/openEntry";
import { ENTITY_TYPE_LABELS } from "@/components/search/EntityResults";
import { AIResultsDisplay } from "./AIResultsDisplay";
import { NotesEditor } from "./EntryNotePanel";
import { NoteCard } from "./NoteCard";
import noteStyles from "./EntryNotePanel.module.css";
import styles from "./ThreadReaderPanels.module.css";

/** Display order for entity groups: who and what first, then the vulnerability and technique detail, then places and the rest. */
const TYPE_ORDER = [
  "threat_actor",
  "malware",
  "tool",
  "cve",
  "cwe",
  "ttp",
  "vendor",
  "product",
  "sector",
  "country",
  "mitigation",
  "observable",
];

const EXTRA_TYPE_LABELS: Record<string, string> = { cwe: "Weaknesses (CWE)", observable: "Indicators" };

function typeLabel(type: string): string {
  return ENTITY_TYPE_LABELS[type] ?? EXTRA_TYPE_LABELS[type] ?? type.replace(/_/g, " ");
}

/** Every entity across the story's articles, grouped by type, each with how many of the articles mention it. */
export function ThreadIntelPanel({ thread }: { thread: StoryThreadDetail }) {
  const { data: entities, isLoading } = useThreadEntities(thread.id);

  const groups = useMemo(() => {
    const byType = new Map<string, ThreadEntity[]>();
    for (const e of entities ?? []) {
      const list = byType.get(e.entity_type) ?? [];
      list.push(e);
      byType.set(e.entity_type, list);
    }
    const rank = (t: string) => {
      const i = TYPE_ORDER.indexOf(t);
      return i < 0 ? TYPE_ORDER.length : i;
    };
    return [...byType.entries()].sort(([a], [b]) => rank(a) - rank(b) || a.localeCompare(b));
  }, [entities]);

  if (isLoading) return <p className={styles.empty}>Loading…</p>;
  if (groups.length === 0) return <p className={styles.empty}>None of this story’s articles name any entities yet.</p>;

  return (
    <div className={styles.panel}>
      {groups.map(([type, items]) => (
        <section key={type} className={styles.group}>
          <h3 className={styles.groupTitle}>
            {typeLabel(type)} <span className={styles.groupCount}>{items.length}</span>
          </h3>
          <ul className={styles.entityList}>
            {items.map((e) => {
              const dest = entityDestination(e.entity_type, e.entity_id);
              return (
                <li key={`${e.entity_type}-${e.entity_id}`}>
                  <Link to={dest.path} onClick={dest.before} className={styles.entityLink}>
                    <span className={styles.entityLabel}>{e.label}</span>
                    <span
                      className={styles.entityCount}
                      title={`Named in ${e.count} of ${thread.entry_count} articles`}
                    >
                      {e.count} of {thread.entry_count}
                    </span>
                  </Link>
                </li>
              );
            })}
          </ul>
        </section>
      ))}
    </div>
  );
}

/** The user's notes on the story itself, then (read-only here) their notes on the story's articles. */
/** `onOpenArticle` opens one of the story's articles the way the story's own lists do (docked beside the story in the feed); without it, the article opens in the reader. */
export function ThreadNotePanel({ threadId, onOpenArticle }: { threadId: string; onOpenArticle?: (entryId: string) => void }) {
  const { data, isLoading } = useThreadNotes(threadId);
  const createNote = useCreateThreadNote();
  const openEntry = useOpenEntry();
  const articleNotes = data?.articles ?? [];

  return (
    <div className={noteStyles.panel}>
      <NotesEditor
        notes={data?.story}
        isLoading={isLoading}
        onCreate={(note) => createNote.mutateAsync({ threadId, data: note })}
      />
      {articleNotes.length > 0 && (
        <section className={styles.articleNotes}>
          <h3 className={styles.groupTitle}>Notes on this story’s articles</h3>
          {articleNotes.map((note) => (
            <NoteCard
              key={note.id}
              title={note.title}
              content={note.content_html || note.content_markdown || ""}
              author={note.creator_username}
              time={formatDate(note.updated_at)}
              isPinned={note.is_pinned}
              editable={false}
              flush
              linkedLabel={note.entry_title ?? "Untitled article"}
              onOpenLinked={note.entry_id ? () => (onOpenArticle ?? openEntry)(note.entry_id!) : undefined}
              onSave={() => undefined}
            />
          ))}
        </section>
      )}
    </div>
  );
}

/** One article's saved AI analysis, fetched only once its row is opened so a 40-article story doesn't fire 40 requests up front. */
function MemberAnalysis({ entryId }: { entryId: string }) {
  const { data, isLoading } = useAIResults("entry", entryId);
  if (isLoading) return <p className={styles.empty}>Loading…</p>;
  if (!data || data.length === 0) return <p className={styles.empty}>No AI analysis saved for this article.</p>;
  return <AIResultsDisplay targetType="entry" targetId={entryId} />;
}

/** The story's own summary and timeline, then each article's saved AI analysis. */
export function ThreadAIPanel({ thread, onOpenArticle }: { thread: StoryThreadDetail; onOpenArticle?: (entryId: string) => void }) {
  const [open, setOpen] = useState<Set<string>>(() => new Set());
  const openEntry = useOpenEntry();
  const members = thread.members.filter((m) => m.role !== "echo");

  const toggle = (entryId: string) =>
    setOpen((prev) => {
      const next = new Set(prev);
      if (next.has(entryId)) next.delete(entryId);
      else next.add(entryId);
      return next;
    });

  return (
    <div className={styles.panel}>
      <section className={styles.group}>
        <h3 className={styles.groupTitle}>Story summary</h3>
        {thread.summary ? (
          <p className={styles.summary}>{thread.summary}</p>
        ) : (
          <p className={styles.empty}>No summary written yet.</p>
        )}
        {thread.narrated_at && thread.beats.length > 0 && (
          <ol className={styles.beats}>
            {thread.beats.map((beat) => (
              <li key={beat.id} className={styles.beat}>
                <span className={styles.beatDate}>{formatDate(beat.occurred_at)}</span>
                <span className={styles.beatHeadline}>{beat.headline}</span>
                {beat.body && <span className={styles.beatBody}>{beat.body}</span>}
              </li>
            ))}
          </ol>
        )}
      </section>
      <section className={styles.group}>
        <h3 className={styles.groupTitle}>
          AI analysis of each article <span className={styles.groupCount}>{members.length}</span>
        </h3>
        <ul className={styles.memberList}>
          {members.map((m) => {
            const isOpen = open.has(m.entry_id);
            return (
              <li key={m.entry_id} className={styles.member}>
                <div className={styles.memberHead}>
                  <button
                    type="button"
                    className={styles.memberToggle}
                    onClick={() => toggle(m.entry_id)}
                    aria-expanded={isOpen}
                  >
                    <span className={`${styles.caret} ${isOpen ? styles.caretOpen : ""}`} aria-hidden="true">
                      <IconChevronRight size={14} stroke={1.75} aria-hidden />
                    </span>
                    <span className={styles.memberTitle}>{m.title}</span>
                  </button>
                  <button
                    type="button"
                    className={styles.memberOpen}
                    onClick={() => (onOpenArticle ?? openEntry)(m.entry_id)}
                    title="Open this article"
                  >
                    Open
                  </button>
                </div>
                <span className={styles.memberMeta}>
                  {formatDate(m.published_at)} · {m.source ?? m.feed_title}
                </span>
                {isOpen && (
                  <div className={styles.memberBody}>
                    <MemberAnalysis entryId={m.entry_id} />
                  </div>
                )}
              </li>
            );
          })}
        </ul>
      </section>
    </div>
  );
}
