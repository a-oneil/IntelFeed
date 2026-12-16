import { useQuery } from "@tanstack/react-query";
import axios from "axios";
import type { TTP, CVE, ThreatActor, MalwareFamily, EntryCountry, Mitigation, OffensiveTool, Vendor, Product, ThreadBeat, ThreadEntity } from "@/api/types";

/** Unauthenticated client for the public share pages: no token, no refresh, no global error toasts. */
export const publicApi = axios.create({ baseURL: "/api", timeout: 15000 });

export interface SharedEntryNote {
  id: string;
  title: string;
  content_markdown: string;
  content_html: string | null;
  tags: string[];
  is_pinned: boolean;
  created_at: string;
  updated_at: string;
}

export interface SharedEntryData {
  id: string;
  title: string;
  author: string | null;
  url: string | null;
  content_html: string | null;
  content_text: string | null;
  summary: string | null;
  published_at: string | null;
  fetched_at: string;
  word_count: number | null;
  image_url: string | null;
  feed_title: string | null;
  feed_type: string | null;
  metadata: Record<string, unknown> | null;
  media: Array<{ id: string; media_type: string; url: string; thumbnail_url: string | null; duration_seconds: number | null }>;
  // Entity arrays use the full API types: the public endpoint returns the same response schemas as the authenticated intelligence endpoints, so the popover fields (description, wikipedia thumbnail, platforms, …) are present.
  ttps: TTP[];
  cves: CVE[];
  threat_actors: ThreatActor[];
  malware: MalwareFamily[];
  countries: EntryCountry[];
  mitigations: Mitigation[];
  tools: OffensiveTool[];
  vendors: Vendor[];
  products: Product[];
  detection_rules: Array<{
    id: string; rule_type: string; title: string; description: string | null;
    rule_content: string; severity: string | null;
  }>;
  glossary_matches: Array<{
    term: {
      id: string; name: string; category: string; description: string;
      search_terms: string[];
    };
    match_count: number;
  }>;
  referenced_urls: Array<{ url: string; context: string }>;
  ai_results: Array<{
    id: string; target_type: string | null; target_id: string | null;
    is_current: boolean; task_id: string; task_name: string | null;
    model_name: string | null; parsed_result: Record<string, unknown> | null;
    cost_estimate: string | null; created_at: string | null;
  }>;
  ai_tasks: Array<{
    id: string; name: string; display_name: string; description: string | null;
    category: string | null; variables: string[]; is_system: boolean;
    created_at: string | null;
  }>;
  notes: SharedEntryNote[];
  shared_at: string;
}

/** One article in a shared story. Every member opens inside the share. */
export interface SharedStoryMember {
  entry_id: string;
  title: string;
  url: string | null;
  published_at: string | null;
  feed_title: string;
  source: string | null;
  role: "origin" | "beat" | "echo" | string;
  duplicate_of_entry_id: string | null;
  readable: boolean;
}

/** GET /shared/story/:token — a story as its public page shows it. */
export interface SharedStoryData {
  id: string;
  title: string;
  summary: string | null;
  status: string;
  entry_count: number;
  source_count: number;
  echo_count: number;
  first_seen: string | null;
  last_seen: string | null;
  peak_at: string | null;
  narrated_at: string | null;
  key_entities: ThreadEntity[];
  beats: ThreadBeat[];
  members: SharedStoryMember[];
  thread_yield: { techniques: number; cves: number; products: number; rules: number; echoes_folded: number };
  shared_at: string;
}

const sharedQuery = { retry: false, staleTime: 60_000 } as const;

/** The article behind an article share link. */
export function useSharedEntry(token: string | undefined) {
  return useQuery({
    queryKey: ["shared-entry", token],
    queryFn: async () => (await publicApi.get<SharedEntryData>(`/shared/${token}`)).data,
    enabled: !!token,
    ...sharedQuery,
  });
}

/** The story behind a story share link. */
export function useSharedStory(token: string | undefined) {
  return useQuery({
    queryKey: ["shared-story", token],
    queryFn: async () => (await publicApi.get<SharedStoryData>(`/shared/story/${token}`)).data,
    enabled: !!token,
    ...sharedQuery,
  });
}

/** One member article of a shared story, in the same shape as a shared article. */
export function useSharedStoryEntry(token: string | undefined, entryId: string | undefined) {
  return useQuery({
    queryKey: ["shared-story-entry", token, entryId],
    queryFn: async () => (await publicApi.get<SharedEntryData>(`/shared/story/${token}/entries/${entryId}`)).data,
    enabled: !!token && !!entryId,
    ...sharedQuery,
  });
}
