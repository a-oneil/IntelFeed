import { IconSearch, IconX } from "@tabler/icons-react";
import { useCallback, useEffect, useId, useMemo, useRef, useState } from "react";
import { useNavigate, useLocation } from "react-router-dom";
import { useUIStore, type SearchScope } from "@/stores/uiStore";
import { useSearchAutocomplete } from "@/hooks/useSearchAutocomplete";
import {
  OmniSearchInput,
  NO_SUGGESTIONS,
  type OmniSearchInputHandle,
  type SuggestionSource,
} from "@/components/search";
import { useIntelSuggestions } from "@/components/search/EntityResults";
import { queryFieldColor } from "@/components/search/queryFields";
import { CommandMenu } from "@/components/search/CommandMenu";
import { useCommandResults, useTrackRecentPages } from "@/components/search/useCommandResults";
import styles from "./HeaderSearch.module.css";

import { Hint } from "@/components/primitives";
interface Props {
  inputRef: React.RefObject<HTMLInputElement | null>;
}

/**
 * The `in:` chip's search scopes, in Tab order. After the last one the chip has a fourth stop, `commands`, which is not a search scope: it switches the field to command mode and leaves the stored scope alone, so the /search page never receives it.
 *
 * The chip does not decide *where* results appear (/search is the only surface that renders them); it decides *what that page contains*.
 */
const SCOPE_CYCLE: SearchScope[] = ["everything", "workbench", "feeds"];

// The chip decides what the results page renders, so the placeholder names that: a field that says "entries & intelligence" while the chip reads `in: feeds` would describe a search the user is not running.
const SCOPE_PLACEHOLDER: Record<SearchScope, string> = {
  everything: "Search entries & intel",
  workbench: "Search actors, malware, CVEs…",
  feeds: "Search articles & stories",
};
const COMMAND_PLACEHOLDER = "Run a command or go to a page";

/** A query starting with this is a command, not a search. Nothing in the search grammar starts with `>`: comparisons only appear inside a field value (`score:>5`). */
const COMMAND_PREFIX = ">";

/** The shape both completion dictionaries are normalized to. */
interface HeaderSuggestion {
  insert: string;
  type?: string;
  text: string;
  description?: string;
  category?: string;
}

/**
 * Which dictionary the field completes against.
 *
 * The entries grammar is completed by `GET /search/autocomplete` (the backend decides whether a token is a bare field prefix or a `field:value`, and answers with field names or DB-backed values). The intelligence grammar is completed from the local `INTEL_FILTER_FIELDS` dictionary, because `/intelligence/search` has no autocomplete endpoint and knows fields the unified one does not (`cve.severity`, `ttp.tactic`, ...).
 *
 * This is module state rather than a prop because `SuggestionSource` is a **hook** with a fixed signature: the composite below has to call both underlying hooks unconditionally and in a stable order, so it cannot receive the scope as an argument, and swapping the whole source between renders would change the hook sequence. Exactly one `HeaderSearch` is mounted at a time (MainLayout and SidebarLayout are mutually exclusive), and the component assigns this during its own render, immediately before the input renders.
 */
let suggestionDictionary: "server" | "intel" | "none" = "server";

const useScopedSuggestions: SuggestionSource<HeaderSuggestion> = (token, enabled) => {
  const mode = suggestionDictionary;
  const { data } = useSearchAutocomplete(token?.text ?? "", enabled && mode === "server");
  const intel = useIntelSuggestions(token, enabled && mode === "intel");
  return useMemo(() => {
    // Command mode draws its own list; offering field completions under it would steal the arrow keys.
    if (mode === "none") return NO_SUGGESTIONS;
    if (mode === "intel") {
      if (intel.length === 0) return NO_SUGGESTIONS;
      return intel.map((s) => ({
        insert: s.insert,
        type: s.type,
        text: s.insert,
        description: s.hint,
        category: "entity",
      }));
    }
    // Falls back to a module-level constant, not a fresh `[]`: the shared hook's selection reset effect keys off this identity, and a new array each render would loop and freeze the tab without failing any test.
    return data ?? NO_SUGGESTIONS;
  }, [mode, intel, data]);
};

/**
 * The one search field in the app, and the app's command launcher.
 *
 * Search: it has no results dropdown of its own, because one would answer the same query as the /search page with different data and cover it. Typing anything routes to /search, which owns the answer, its facet rail, and its own reader.
 *
 * Commands: the chip's `commands` stop (also ⌘K) switches the field to command mode, where the text filters the command list in `components/search/commands.ts` and nothing is sent to /search. A query starting with `>` does the same without touching the chip, like VS Code's command palette; deleting that `>` goes back to searching. Escape, or cycling the chip on, leaves command mode. The command text is kept in local state, not in the store's search query, so the /search page never sees it.
 */
export function HeaderSearch({ inputRef }: Props) {
  const navigate = useNavigate();
  const location = useLocation();
  const headerSearchQuery = useUIStore((s) => s.headerSearchQuery);
  const setHeaderSearchQuery = useUIStore((s) => s.setHeaderSearchQuery);
  const scope = useUIStore((s) => s.searchScope);
  const setScope = useUIStore((s) => s.setSearchScope);
  const searchRef = useRef<OmniSearchInputHandle>(null);
  const isMac = typeof navigator !== "undefined" && /Mac|iP(hone|ad|od)/.test(navigator.platform);
  const menuId = useId();

  const onSearchPage = location.pathname === "/search";

  // --- Command mode ---
  // `command` is the command query (without any ">"), or null when the field is searching. `prefixed` is whether it was entered by typing ">", which then stays visible in the field; entered from the chip or ⌘K, there is no ">".
  const [command, setCommand] = useState<string | null>(null);
  const [prefixed, setPrefixed] = useState(false);
  const [commandMenuOpen, setCommandMenuOpen] = useState(false);
  const [commandIndex, setCommandIndex] = useState(0);
  const commandMode = command !== null;

  useTrackRecentPages();

  const leaveCommandMode = useCallback(() => {
    setCommand(null);
    setPrefixed(false);
    setCommandMenuOpen(false);
    setCommandIndex(0);
  }, []);

  /** Leave command mode and drop focus: Escape, the clear button, and after a command runs. */
  const exitCommandMode = useCallback(() => {
    leaveCommandMode();
    inputRef.current?.blur();
  }, [leaveCommandMode, inputRef]);

  /** The chip's `commands` stop and ⌘K: an empty command query, no ">" in the field. */
  const enterCommandMode = useCallback(() => {
    setCommand("");
    setPrefixed(false);
    setCommandMenuOpen(true);
    setCommandIndex(0);
    inputRef.current?.focus();
  }, [inputRef]);

  const commandResults = useCommandResults(commandMode && commandMenuOpen ? command : null, exitCommandMode);
  const activeCommand = Math.min(commandIndex, Math.max(commandResults.length - 1, 0));

  // ⌘K (handled by the layouts) bumps a counter in the store. The first value seen is the one this field mounted with, so crossing a layout boundary, which remounts the header, doesn't count as a press.
  const commandModeRequest = useUIStore((s) => s.commandModeRequest);
  const seenRequest = useRef(commandModeRequest);
  const commandModeRef = useRef(commandMode);
  commandModeRef.current = commandMode;
  useEffect(() => {
    if (commandModeRequest === seenRequest.current) return;
    seenRequest.current = commandModeRequest;
    // A second ⌘K while the field is in command mode and focused closes it.
    if (commandModeRef.current && document.activeElement === inputRef.current) exitCommandMode();
    else enterCommandMode();
  }, [commandModeRequest, enterCommandMode, exitCommandMode, inputRef]);

  // See `suggestionDictionary`: assigned during render, read by the composite suggestion hook when the input renders a moment later.
  suggestionDictionary = commandMode ? "none" : scope === "workbench" ? "intel" : "server";

  // Leaving /search abandons the query, so returning to the reader doesn't come back to a field still holding the last search.
  //
  // Keyed on the *transition* away, not on "not currently on /search": typing from the feed reader sets the query one render before `navigate` lands, and a plain `!onSearchPage` guard would clear every keystroke in that gap, so the field could never hold a query anywhere but on the search page.
  const wasOnSearchPage = useRef(onSearchPage);
  useEffect(() => {
    if (wasOnSearchPage.current && !onSearchPage) setHeaderSearchQuery("");
    wasOnSearchPage.current = onSearchPage;
  }, [onSearchPage, setHeaderSearchQuery]);

  /**
   * Any typing sends the user to the surface that can answer.
   *
   * The scope is left unchanged: it is the user's setting, not the route's. Seeding it from the route (`in: workbench` from the workbench, `in: feeds` from the reader) would silently narrow a search the user never asked to narrow. It stays wherever they last put it, defaulting to `everything`.
   */
  const openSearchPage = useCallback(() => {
    if (onSearchPage) return;
    navigate("/search");
  }, [onSearchPage, navigate]);

  // Arriving at /search from the feed reader crosses a layout boundary (MainLayout → SidebarLayout), and each layout renders its own AppHeader, so this field unmounts and a fresh one mounts mid-word. The query lives in the store and survives; focus and the caret do not. Restore both right after mount so the user keeps typing into the same word.
  useEffect(() => {
    if (!onSearchPage || !headerSearchQuery) return;
    const el = inputRef.current;
    if (!el || document.activeElement === el) return;
    el.focus();
    el.setSelectionRange(el.value.length, el.value.length);
    // Mount-only: re-running on every keystroke would fight a deliberate blur.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  // everything → workbench → feeds → commands → everything.
  const cycleScope = useCallback(() => {
    if (commandMode) {
      leaveCommandMode();
      setScope(SCOPE_CYCLE[0]);
    } else if (scope === SCOPE_CYCLE[SCOPE_CYCLE.length - 1]) {
      enterCommandMode();
      return;
    } else {
      setScope(SCOPE_CYCLE[SCOPE_CYCLE.indexOf(scope) + 1]);
    }
    inputRef.current?.focus();
  }, [commandMode, scope, setScope, inputRef, leaveCommandMode, enterCommandMode]);

  const handleClear = () => {
    if (commandMode) {
      exitCommandMode();
      return;
    }
    setHeaderSearchQuery("");
    searchRef.current?.close();
    inputRef.current?.blur();
  };

  // Keys the shared input doesn't claim. It handles the Escape ladder and the suggestion arrows/Tab/Enter first, so Tab only reaches the scope chip when no completion is offered.
  const handleExtraKeys = (e: React.KeyboardEvent) => {
    if (commandMode) {
      // The list stops at both ends (no wrap, nothing deselected), so Enter always runs something.
      if (e.key === "ArrowDown") {
        e.preventDefault();
        setCommandMenuOpen(true);
        setCommandIndex(Math.min(activeCommand + 1, commandResults.length - 1));
        return true;
      }
      if (e.key === "ArrowUp") {
        e.preventDefault();
        setCommandIndex(Math.max(activeCommand - 1, 0));
        return true;
      }
      if (e.key === "Enter") {
        e.preventDefault();
        commandResults[activeCommand]?.onSelect();
        return true;
      }
      if (e.key === "Tab" && !e.shiftKey) {
        e.preventDefault();
        cycleScope();
        return true;
      }
      return false;
    }
    if (e.key === "Tab" && !e.shiftKey) {
      e.preventDefault();
      cycleScope();
      return true;
    }
    if (e.key === "Enter") {
      openSearchPage();
      return true;
    }
    return false;
  };

  // Second Escape step (the first, closing an open completion list, is handled by the shared input): clear the field.
  const handleEscape = () => {
    if (commandMode) {
      exitCommandMode();
      return;
    }
    setHeaderSearchQuery("");
    inputRef.current?.blur();
  };

  return (
    <div
      className={styles.wrapper}
      // Focus leaving the field (and its menu) closes the command list; the field stays in command mode, and focusing it again reopens the list.
      onBlur={(e) => {
        if (commandMode && !e.currentTarget.contains(e.relatedTarget as Node | null)) setCommandMenuOpen(false);
      }}
    >
      {/* Without this, scope changes are silent to a screen reader: Tab changes the chip without moving focus. */}
      <span className={styles.srOnly} aria-live="polite">Search scope: {commandMode ? "commands" : scope}</span>
      <OmniSearchInput<HeaderSuggestion>
        inputRef={inputRef}
        controlRef={searchRef}
        value={command === null ? headerSearchQuery : prefixed ? COMMAND_PREFIX + command : command}
        onChange={(next) => {
          // Entered from the chip: every keystroke is the command query, and emptying the field stays in command mode. A typed ">" here is redundant and dropped.
          if (commandMode && !prefixed) {
            setCommand(next.startsWith(COMMAND_PREFIX) ? next.slice(COMMAND_PREFIX.length) : next);
            setCommandMenuOpen(true);
            setCommandIndex(0);
            return;
          }
          if (next.startsWith(COMMAND_PREFIX)) {
            setCommand(next.slice(COMMAND_PREFIX.length));
            setPrefixed(true);
            setCommandMenuOpen(true);
            setCommandIndex(0);
            return;
          }
          // The ">" was deleted: back to searching with whatever is left.
          if (commandMode) leaveCommandMode();
          setHeaderSearchQuery(next);
          if (next.trim()) openSearchPage();
        }}
        onFocus={() => {
          if (commandMode) setCommandMenuOpen(true);
          else if (headerSearchQuery.trim()) openSearchPage();
        }}
        // ArrowUp past the top deselects (-1 is a real state) and neither arrow wraps.
        wrap={false}
        allowDeselect
        // The autocomplete query is already cheap and heavily cached (60s staleTime), and the token has to keep up with the caret, so it stays undebounced. The results page runs its own debounce.
        debounceMs={0}
        // This field is the only owner of the "/" key on desktop, since it renders on every desktop route. The workbench's mobile overlay keeps its own, because "/" there has to *open* the overlay before there is an input to focus.
        ownsSlashKey
        slashKeyOwnerLabel="HeaderSearch"
        onEscape={handleEscape}
        extraKeys={handleExtraKeys}
        suggestionSource={useScopedSuggestions}
        placeholder={commandMode ? COMMAND_PLACEHOLDER : SCOPE_PLACEHOLDER[scope]}
        classes={{
          wrapper: styles.omniWrapper,
          inputRow: styles.inputRow,
          input: styles.input,
          dropdown: styles.suggestionsDropdown,
        }}
        leading={
          <>
            <IconSearch size={14} stroke={1.75} className={styles.searchIcon} aria-hidden />
            <button
              type="button"
              className={styles.scopeChip}
              // Keep the caret where it was — the chip is a control, not a destination.
              onMouseDown={(e) => e.preventDefault()}
              onClick={cycleScope}
              aria-label={`Search scope: ${commandMode ? "commands" : scope}. Activate, or press Tab in the field, to change it.`}
              title="Search scope. Press Tab to cycle."
            >
              <span className={styles.scopeChipKey}>in:</span>
              {commandMode ? "commands" : scope}
            </button>
          </>
        }
        trailing={
          (commandMode || headerSearchQuery) && (
            <Hint title={commandMode ? "Back to search" : "Clear search"}><button className={styles.clearBtn} onClick={handleClear} aria-label={commandMode ? "Back to search" : "Clear search"}>
              <IconX size={14} stroke={1.75} aria-hidden />
            </button></Hint>
          )
        }
        renderSuggestion={(item, ctx) => (
          <button
            ref={ctx.ref}
            className={`${styles.suggestionItem} ${ctx.active ? styles.suggestionSelected : ""}`}
            onMouseDown={(e) => { e.preventDefault(); ctx.select(); }}
            onMouseEnter={ctx.activate}
          >
            {/* Colored by the field's namespace, from the same table the query-language reference uses, so a `cve:` completion is CVE red on every theme. */}
            <span
              className={styles.suggestionDot}
              style={{ backgroundColor: queryFieldColor(item.insert || item.text) }}
            />
            <span className={styles.suggestionName}>{item.text}</span>
            {item.description && <span className={styles.suggestionCount}>{item.description}</span>}
          </button>
        )}
      />
      {commandMode && commandMenuOpen && (
        <CommandMenu
          id={menuId}
          results={commandResults}
          activeIndex={activeCommand}
          onActivate={setCommandIndex}
          filtering={command.trim().length > 0}
          isMac={isMac}
        />
      )}
    </div>
  );
}
