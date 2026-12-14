import { Link, useParams } from "react-router-dom";
import { IntelFeedLogo } from "@/components/IntelFeedLogo";
import { RouteFallback } from "@/components/RouteFallback";
import { Chip } from "@/components/primitives/Chip";
import { useSharedStory, useSharedStoryEntry, type SharedStoryMember } from "@/hooks/useShared";
import { formatDate } from "@/utils/formatDate";
import readerStyles from "@/components/EntryReader.module.css";
import threadStyles from "@/components/ThreadReader.module.css";
import sharedStyles from "./SharedEntryPage.module.css";
import styles from "./SharedStoryPage.module.css";
import { SharedArticleView } from "./SharedArticleView";
import { SharedLinkError } from "./SharedLinkError";

const KIND_LABEL: Record<string, string> = {
  first_disclosure: "First disclosure",
  new_tradecraft: "New technique",
  peak: "Peak coverage",
  update: "Update",
};

/** Where a member article opens inside the share. */
export function sharedStoryArticlePath(token: string, entryId: string): string {
  return `/shared/story/${token}/a/${entryId}`;
}

function MemberRow({ token, member, meta }: { token: string; member: SharedStoryMember; meta: string }) {
  const body = (
    <>
      <span className={threadStyles.memberMeta}>
        {meta}
        {member.role === "origin" && <span className={threadStyles.originTag}>first</span>}
      </span>
      <span className={threadStyles.memberTitle}>{member.title}</span>
    </>
  );
  return (
    <li>
      {member.readable ? (
        <Link className={`${threadStyles.member} ${styles.link}`} to={sharedStoryArticlePath(token, member.entry_id)}>
          {body}
        </Link>
      ) : (
        <div className={threadStyles.member}>{body}</div>
      )}
    </li>
  );
}

/**
 * The public page behind a story share link (`/shared/story/:token`). It reads like the story in the reader: summary, timeline and coverage. Each article in the story opens inside the share, with a link back here.
 */
export function SharedStoryPage() {
  const { token = "" } = useParams<{ token: string }>();
  const { data: story, isLoading, error } = useSharedStory(token);

  if (isLoading) return <RouteFallback />;
  if (error || !story) return <SharedLinkError error={error} fallback="Could not load this story." />;

  const echoes = story.members.filter((m) => m.role === "echo");
  const spineMembers = story.members.filter((m) => m.role !== "echo");
  const firstMember = spineMembers[0];
  const readable = new Set(story.members.filter((m) => m.readable).map((m) => m.entry_id));
  const y = story.thread_yield;

  return (
    <div className={sharedStyles.page}>
      <div className={readerStyles.readerContainer}>
        <div className={readerStyles.articlePane}>
          <div className={`${readerStyles.topBar} ${sharedStyles.topBar}`}>
            <a className={sharedStyles.brand} href="/" title="Go to IntelFeed" aria-label="Go to IntelFeed">
              <IntelFeedLogo size={18} className={sharedStyles.brandLogo} />
              <span>
                Intel<span className={sharedStyles.brandAccent}>Feed</span>
              </span>
            </a>
            <Chip className={sharedStyles.sharedBadge}>Shared Story</Chip>
          </div>

          <article className={`${threadStyles.reader} ${styles.reader}`}>
            <header className={threadStyles.header} id="story-summary">
              <div className={threadStyles.kicker}>
                <span className={threadStyles.status}>{story.status}</span>
                <span>
                  {formatDate(story.first_seen)} to {formatDate(story.last_seen)}
                </span>
                {firstMember?.source && <span>first: {firstMember.source}</span>}
              </div>
              <h1 className={threadStyles.title}>{story.title}</h1>
              {story.summary && <p className={threadStyles.summary}>{story.summary}</p>}

              <div className={threadStyles.stats}>
                <span>
                  <b>{story.entry_count}</b> articles
                </span>
                <span>
                  <b>{story.source_count}</b> outlets
                </span>
                {y.techniques > 0 && (
                  <span>
                    <b>{y.techniques}</b> techniques
                  </span>
                )}
                {y.cves > 0 && (
                  <span>
                    <b>{y.cves}</b> CVEs
                  </span>
                )}
                {y.rules > 0 && (
                  <span>
                    <b>{y.rules}</b> rules
                  </span>
                )}
                {y.echoes_folded > 0 && (
                  <span>
                    <b>{y.echoes_folded}</b> re-reports grouped
                  </span>
                )}
              </div>

              {!story.narrated_at && (
                <p className={threadStyles.heuristicNote}>Timeline grouped by day. Summary not written yet.</p>
              )}

              {story.key_entities.length > 0 && (
                <div className={threadStyles.entities}>
                  {story.key_entities.slice(0, 8).map((e) => (
                    <span key={`${e.entity_type}-${e.entity_id}`} className={`${threadStyles.entityChip} ${styles.entity}`}>
                      {e.label}
                      <span className={threadStyles.entityCount}>{e.count}</span>
                    </span>
                  ))}
                </div>
              )}
            </header>

            <section className={threadStyles.spine} id="story-timeline">
              <h2 className={threadStyles.sectionTitle}>Timeline</h2>
              {story.beats.map((beat) => (
                <div key={beat.id} className={threadStyles.beat}>
                  <div className={threadStyles.beatMeta}>
                    <span className={threadStyles.beatDate}>{formatDate(beat.occurred_at)}</span>
                    <span className={`${threadStyles.beatKind} ${threadStyles[beat.kind] ?? ""}`}>
                      {KIND_LABEL[beat.kind] ?? beat.kind}
                    </span>
                  </div>
                  {beat.lead_entry_id && readable.has(beat.lead_entry_id) ? (
                    <Link
                      className={`${threadStyles.beatHeadline} ${styles.link}`}
                      to={sharedStoryArticlePath(token, beat.lead_entry_id)}
                    >
                      {beat.headline}
                    </Link>
                  ) : (
                    <span className={threadStyles.beatHeadline}>{beat.headline}</span>
                  )}
                  {beat.body && <p className={threadStyles.beatBody}>{beat.body}</p>}
                  {beat.collapsed_count > 0 && (
                    <p className={threadStyles.collapsed}>
                      {beat.collapsed_count} near-duplicate {beat.collapsed_count === 1 ? "re-report" : "re-reports"} grouped
                    </p>
                  )}
                </div>
              ))}
            </section>

            <section className={threadStyles.members} id="story-coverage">
              <h2 className={threadStyles.sectionTitle}>Coverage</h2>
              <ul className={threadStyles.memberList}>
                {spineMembers.map((m) => (
                  <MemberRow
                    key={m.entry_id}
                    token={token}
                    member={m}
                    meta={`${formatDate(m.published_at)} · ${m.source ?? m.feed_title}`}
                  />
                ))}
              </ul>
              {echoes.length > 0 && (
                <details className={threadStyles.echoes}>
                  <summary>
                    {echoes.length} re-{echoes.length === 1 ? "report" : "reports"} grouped
                  </summary>
                  <ul className={threadStyles.memberList}>
                    {echoes.map((m) => (
                      <MemberRow
                        key={m.entry_id}
                        token={token}
                        member={m}
                        meta={`${formatDate(m.published_at)} · ${m.source ?? m.feed_title}`}
                      />
                    ))}
                  </ul>
                </details>
              )}
            </section>
          </article>
        </div>
      </div>
    </div>
  );
}

/** One article of a shared story (`/shared/story/:token/a/:entryId`), in the shared article view, with a link back to the story. */
export function SharedStoryArticlePage() {
  const { token = "", entryId = "" } = useParams<{ token: string; entryId: string }>();
  const { data: entry, isLoading, error } = useSharedStoryEntry(token, entryId);

  if (isLoading) return <RouteFallback />;
  if (error || !entry) return <SharedLinkError error={error} fallback="Could not load this article." />;

  return (
    <SharedArticleView
      key={entry.id}
      entry={entry}
      badge="Shared Story"
      ttsShareBase={`/shared/story/${token}/entries/${entry.id}`}
      backLink={{ to: `/shared/story/${token}`, label: "Back to the story" }}
    />
  );
}
