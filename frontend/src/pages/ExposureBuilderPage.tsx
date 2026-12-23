import { IconPencil, IconPlus, IconTrash, IconX } from "@tabler/icons-react";
import { useEffect, useMemo, useRef, useState } from "react";
import { createPortal } from "react-dom";
import { useNavigate, useSearchParams } from "react-router-dom";
import { useQuery } from "@tanstack/react-query";
import { toast } from "sonner";
import api from "@/api/client";
import { PageHeader } from "@/components/primitives/PageHeader";
import { Chip, Select, useAnchoredPosition } from "@/components/primitives";
import {
  useIntelProfiles,
  useCreateIntelProfile,
  useUpdateIntelProfile,
  useDeleteIntelProfile,
  useProfileThreatSurface,
  useSectorVocabulary,
} from "@/hooks/useIntelProfiles";
import { useGenerateExposureReport } from "@/hooks/useIntelReports";
import { selectIsAdmin, useAuthStore } from "@/stores/authStore";
import { confirmDialog } from "@/utils/dialog";
import type { Country, IntelProfile, PaginatedResponse, ThreatSurfaceItem } from "@/api/types";
import styles from "./ExposureBuilderPage.module.css";

/** Threat Exposure Report builder: pick (or create) an intel profile (a named regions × verticals scope), then curate the matched threat surface with keep/drop before the report draft is generated. Profiles are plural (per customer, portfolio, or watch area), never a single "the org". */
export function ExposureBuilderPage() {
  const navigate = useNavigate();
  const [params] = useSearchParams();
  const { data: profiles } = useIntelProfiles();
  const [profileId, setProfileId] = useState<string | null>(params.get("profile"));
  // The profile form is open to create a profile, or to edit the selected one.
  const [formMode, setFormMode] = useState<"create" | "edit" | null>(null);
  const creating = formMode === "create";
  const deleteProfile = useDeleteIntelProfile();
  const userId = useAuthStore((s) => s.user?.id);
  const isAdmin = useAuthStore(selectIsAdmin);

  const selected = profiles?.find((p) => p.id === profileId) ?? null;
  const editing = formMode === "edit" && !!selected;
  // Same rule as the server: the author or an admin; a profile with no author is open to any signed-in user.
  const canModify =
    !!selected && !!userId && (isAdmin || selected.created_by === null || selected.created_by === userId);

  const removeSelected = async () => {
    if (!selected) return;
    const ok = await confirmDialog({
      title: "Delete profile",
      message: `Delete "${selected.name}"? Reports already built from it keep their scope.`,
      confirmLabel: "Delete",
      destructive: true,
    });
    if (!ok) return;
    try {
      await deleteProfile.mutateAsync(selected.id);
      toast.success(`Profile "${selected.name}" deleted`);
      setFormMode(null);
      setProfileId(null);
    } catch {
      /* The query client's MutationCache onError shows the server's message. */
    }
  };

  return (
    <div className={styles.page}>
      <PageHeader
        title="Threat Exposure Report"
        subtitle="Pick a scope of regions and verticals, then keep or drop the actors and malware reported active against it."
      />
      <div className={styles.body}>
        <section className={styles.scopeRow}>
          <span className={styles.label}>Intel profile</span>
          <Select
            value={profileId ?? ""}
            onChange={(v) => {
              setFormMode(null);
              setProfileId(v || null);
            }}
          >
            <option value="">Choose a profile…</option>
            {(profiles ?? []).map((p) => (
              <option key={p.id} value={p.id}>
                {p.name}
              </option>
            ))}
          </Select>
          <button className={styles.ghostBtn} onClick={() => { setProfileId(null); setFormMode("create"); }}>
            <IconPlus size={14} stroke={1.75} aria-hidden /> New profile
          </button>
          {canModify && (
            <>
              <button className={styles.ghostBtn} onClick={() => setFormMode("edit")} disabled={editing}>
                <IconPencil size={14} stroke={1.75} aria-hidden /> Edit
              </button>
              <button className={styles.ghostBtn} onClick={removeSelected} disabled={deleteProfile.isPending}>
                <IconTrash size={14} stroke={1.75} aria-hidden /> Delete
              </button>
            </>
          )}
          {selected && (
            <span className={styles.scopeChips}>
              {selected.countries.map((c) => (
                <Chip key={c.id} tint="var(--entity-country)">{c.name}</Chip>
              ))}
              {selected.sector_labels.map((s) => (
                <Chip key={s} tint="var(--entity-sector)">{s}</Chip>
              ))}
              <Chip>last {selected.window_days}d</Chip>
            </span>
          )}
        </section>

        {creating && (
          <ProfileForm
            key="new"
            onSaved={(id) => {
              setFormMode(null);
              setProfileId(id);
            }}
            onCancel={() => setFormMode(null)}
          />
        )}

        {editing && selected && (
          <ProfileForm
            key={selected.id}
            profile={selected}
            onSaved={() => setFormMode(null)}
            onCancel={() => setFormMode(null)}
          />
        )}

        {/* Hidden while the profile is being edited: its matches belong to the scope as last saved. */}
        {selected && !editing && <SurfaceStep profileId={selected.id} profileName={selected.name} onDone={(reportId) => navigate(`/workbench/report/${reportId}`)} />}

        {!selected && !creating && (
          <p className={styles.empty}>
            A profile is a saved scope you report against, one per customer, portfolio, or watch
            area. Choose one above or create one.
          </p>
        )}
      </div>
    </div>
  );
}

const WINDOW_OPTIONS = [
  { days: 30, label: "30 days" },
  { days: 90, label: "90 days" },
  { days: 180, label: "180 days" },
  { days: 365, label: "1 year" },
];

/** Creates a profile, or edits `profile` when one is passed. */
function ProfileForm({
  profile,
  onSaved,
  onCancel,
}: {
  profile?: IntelProfile;
  onSaved: (id: string) => void;
  onCancel: () => void;
}) {
  const [name, setName] = useState(profile?.name ?? "");
  const [windowDays, setWindowDays] = useState(profile?.window_days ?? 90);
  const [countrySearch, setCountrySearch] = useState("");
  const [countries, setCountries] = useState<{ id: string; name: string }[]>(profile?.countries ?? []);
  const [sectors, setSectors] = useState<string[]>(profile?.sectors ?? []);
  const { data: vocabulary } = useSectorVocabulary();
  const createProfile = useCreateIntelProfile();
  const updateProfile = useUpdateIntelProfile();
  const saving = createProfile.isPending || updateProfile.isPending;
  // A profile saved over the API can have a window the list doesn't offer; keep it selectable.
  const windowOptions = WINDOW_OPTIONS.some((o) => o.days === windowDays)
    ? WINDOW_OPTIONS
    : [...WINDOW_OPTIONS, { days: windowDays, label: `${windowDays} days` }].sort((a, b) => a.days - b.days);

  const { data: countryOptions } = useQuery({
    queryKey: ["country-picker", countrySearch],
    queryFn: async () => {
      const { data } = await api.get<PaginatedResponse<Country>>("/countries", {
        params: { search: countrySearch || undefined, limit: 8, sort_by: "article_count" },
      });
      return data.items;
    },
    enabled: countrySearch.length >= 2,
  });
  const pickerOpen = countrySearch.length >= 2 && (countryOptions?.length ?? 0) > 0;
  const pickerInputRef = useRef<HTMLInputElement>(null);
  const pickerMenuRef = useRef<HTMLSpanElement>(null);
  // Portaled so the report builder form's container doesn't clip the country list.
  const pickerStyle = useAnchoredPosition(pickerOpen, pickerInputRef, pickerMenuRef, { matchWidth: true });

  const submit = async () => {
    if (!name.trim()) {
      toast.error("Give the profile a name");
      return;
    }
    const body = {
      name: name.trim(),
      country_ids: countries.map((c) => c.id),
      sectors,
      window_days: windowDays,
    };
    try {
      const saved = profile
        ? await updateProfile.mutateAsync({ id: profile.id, ...body })
        : await createProfile.mutateAsync(body);
      toast.success(`Profile "${saved.name}" saved`);
      onSaved(saved.id);
    } catch {
      /* The query client's MutationCache onError shows the server's message. */
    }
  };

  return (
    <section className={styles.formCard}>
      <div className={styles.formRow}>
        <label className={styles.label} htmlFor="profile-name">Name</label>
        <input
          id="profile-name"
          className={styles.input}
          placeholder="e.g. FinServ & Healthcare portfolio"
          value={name}
          onChange={(e) => setName(e.target.value)}
        />
        <label className={styles.label} htmlFor="profile-window">Window</label>
        <Select
          id="profile-window"
          value={windowDays}
          onChange={(v) => setWindowDays(Number(v))}
        >
          {windowOptions.map((o) => (
            <option key={o.days} value={o.days}>
              {o.label}
            </option>
          ))}
        </Select>
      </div>

      <div className={styles.formRow}>
        <span className={styles.label}>Regions</span>
        <span className={styles.picked}>
          {countries.map((c) => (
            <button
              key={c.id}
              className={styles.pickedChip}
              title="Remove"
              onClick={() => setCountries((prev) => prev.filter((x) => x.id !== c.id))}
            >
              {c.name} <IconX size={12} stroke={2} aria-hidden />
            </button>
          ))}
        </span>
        <span className={styles.pickerWrap}>
          <input
            ref={pickerInputRef}
            className={styles.input}
            placeholder="Search countries…"
            value={countrySearch}
            onChange={(e) => setCountrySearch(e.target.value)}
          />
          {pickerOpen && createPortal(
            <span className={styles.pickerMenu} ref={pickerMenuRef} style={pickerStyle}>
              {countryOptions!
                .filter((o) => !countries.some((c) => c.id === o.id))
                .map((o) => (
                  <button
                    key={o.id}
                    className={styles.pickerItem}
                    onClick={() => {
                      setCountries((prev) => [...prev, { id: o.id, name: o.name }]);
                      setCountrySearch("");
                    }}
                  >
                    {o.name}
                  </button>
                ))}
            </span>,
            document.body,
          )}
        </span>
      </div>

      <div className={styles.formRow}>
        <span className={styles.label}>Verticals</span>
        <span className={styles.sectorGrid}>
          {(vocabulary ?? []).map((s) => {
            const on = sectors.includes(s.slug);
            return (
              <button
                key={s.slug}
                className={`${styles.sectorChip} ${on ? styles.sectorChipOn : ""}`}
                aria-pressed={on}
                onClick={() =>
                  setSectors((prev) => (on ? prev.filter((x) => x !== s.slug) : [...prev, s.slug]))
                }
              >
                {s.label}
              </button>
            );
          })}
        </span>
      </div>

      <div className={styles.formActions}>
        <button className={styles.ghostBtn} onClick={onCancel}>Cancel</button>
        <button className={styles.primaryBtn} onClick={submit} disabled={saving}>
          {saving ? "Saving…" : profile ? "Save changes" : "Save profile"}
        </button>
      </div>
    </section>
  );
}

function SurfaceStep({
  profileId,
  profileName,
  onDone,
}: {
  profileId: string;
  profileName: string;
  onDone: (reportId: string) => void;
}) {
  const { data: surface, isLoading, isFetching } = useProfileThreatSurface(profileId);
  const generate = useGenerateExposureReport();
  // Ids of dropped items. Everything matched starts kept except what the profile's saved curation dropped in the last report.
  const [dropped, setDropped] = useState<Set<string>>(new Set());

  useEffect(() => {
    if (!surface) return;
    const remembered = new Set([
      ...(surface.curation?.dropped?.actors ?? []),
      ...(surface.curation?.dropped?.malware ?? []),
    ]);
    setDropped(remembered);
  }, [surface]);

  const items = useMemo(
    () => [...(surface?.actors ?? []), ...(surface?.malware ?? [])].sort((a, b) => b.score - a.score),
    [surface]
  );

  const keptCount = items.filter((i) => !dropped.has(i.id)).length;

  const createReport = async () => {
    const kept = items.filter((i) => !dropped.has(i.id));
    const droppedItems = items.filter((i) => dropped.has(i.id));
    try {
      const report = await generate.mutateAsync({
        profile_id: profileId,
        actor_ids: kept.filter((i) => i.entity_type === "threat_actor").map((i) => i.id),
        malware_ids: kept.filter((i) => i.entity_type === "malware").map((i) => i.id),
        dropped_actor_ids: droppedItems.filter((i) => i.entity_type === "threat_actor").map((i) => i.id),
        dropped_malware_ids: droppedItems.filter((i) => i.entity_type === "malware").map((i) => i.id),
      });
      toast.success("Exposure report drafted");
      onDone(report.id);
    } catch {
      /* The query client's MutationCache onError shows the error toast. */
    }
  };

  // Also while refetching: after the profile is edited, the cached matches are for the old scope.
  if (isLoading || isFetching) return <p className={styles.empty}>Matching the threat surface…</p>;
  if (!items.length)
    return (
      <p className={styles.empty}>
        No actors or malware match this scope within the window. Widen the window, add regions
        or verticals, or check that country and sector extraction has run.
      </p>
    );

  return (
    <section>
      <div className={styles.surfaceHead}>
        <h2 className={styles.surfaceTitle}>Matched threat surface</h2>
        <span className={styles.surfaceCount}>
          {surface!.actors.length} actors · {surface!.malware.length} malware · last{" "}
          {surface!.window_days} days
        </span>
        <button
          className={styles.primaryBtn}
          onClick={createReport}
          disabled={generate.isPending || keptCount === 0}
        >
          {generate.isPending ? "Building…" : `Create report (${keptCount} kept)`}
        </button>
      </div>
      <div className={styles.cards}>
        {items.map((item) => (
          <SurfaceCard
            key={item.id}
            item={item}
            isDropped={dropped.has(item.id)}
            onToggle={(drop) =>
              setDropped((prev) => {
                const next = new Set(prev);
                if (drop) next.add(item.id);
                else next.delete(item.id);
                return next;
              })
            }
          />
        ))}
      </div>
      <p className={styles.footnote}>
        Keep and drop choices are saved on “{profileName}” for the next report. Partial matches
        (region or vertical only) rank lower.
      </p>
    </section>
  );
}

function SurfaceCard({
  item,
  isDropped,
  onToggle,
}: {
  item: ThreatSurfaceItem;
  isDropped: boolean;
  onToggle: (drop: boolean) => void;
}) {
  const tint = item.entity_type === "threat_actor" ? "var(--entity-actor)" : "var(--entity-malware)";
  return (
    <div className={`${styles.card} ${isDropped ? styles.cardDropped : ""}`}>
      <div className={styles.cardRow}>
        <div className={styles.cardIdent}>
          <span className={styles.cardName} style={{ color: tint }}>
            {item.name}
          </span>
          <span className={styles.cardAlias}>
            {[item.subtype, ...(item.aliases ?? [])].filter(Boolean).slice(0, 3).join(" · ")}
          </span>
        </div>
        <div className={styles.why}>
          {item.matched_regions.length > 0 && (
            <span className={styles.whyChip}>
              regions: <b className={styles.whyRegion}>{item.matched_regions.join(", ")}</b>
              {item.region_sources.includes("claim") ? " (claimed)" : ""}
            </span>
          )}
          {item.matched_sectors.length > 0 && (
            <span className={styles.whyChip}>
              verticals: <b className={styles.whySector}>{item.matched_sectors.join(", ")}</b>
            </span>
          )}
          {item.victim_count > 0 && (
            <span className={styles.whyChip}>
              <b className={styles.whyVictim}>{item.victim_count}</b> tracked victims
            </span>
          )}
          <span className={styles.whyChip}>
            <b>{item.entry_count}</b> entries
          </span>
          {item.partial && <span className={styles.partialFlag}>partial match</span>}
        </div>
        <div className={styles.keep}>
          <button
            className={`${styles.keepBtn} ${!isDropped ? styles.keepOn : ""}`}
            onClick={() => onToggle(false)}
          >
            Keep
          </button>
          <button
            className={`${styles.keepBtn} ${isDropped ? styles.dropOn : ""}`}
            onClick={() => onToggle(true)}
          >
            Drop
          </button>
        </div>
      </div>
      {item.latest_entry && (
        <div className={styles.evidence}>
          Latest: {item.latest_entry.title}
          {item.latest_entry.published_at &&
            ` · ${new Date(item.latest_entry.published_at).toLocaleDateString()}`}
        </div>
      )}
    </div>
  );
}
