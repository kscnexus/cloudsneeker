"use client";

import { Search } from "lucide-react";
import Link from "next/link";
import { useRouter } from "next/navigation";
import { useEffect, useRef, useState } from "react";

import {
  SEARCH_MAX_LENGTH,
  SEARCH_MIN_LENGTH,
  SEARCH_PARAM,
  SEARCH_PATH,
  type SearchGroupItem,
  toSearchGroups,
} from "@/cloudsneeker/lib/global-search";
import { Input } from "@/components/shadcn";
import { cn } from "@/lib/utils";

/** Wait after the last keystroke before searching. */
export const SEARCH_DEBOUNCE_MS = 250;
const HITS_PER_GROUP = 3;

interface GlobalSearchBoxProps {
  defaultValue?: string;
  className?: string;
  autoFocus?: boolean;
  /** Show results under the box while typing (off on the search page). */
  live?: boolean;
}

/** True for Ctrl+K, or Cmd+K on a Mac. */
export const isSearchShortcut = (
  event: Pick<KeyboardEvent, "key" | "metaKey" | "ctrlKey" | "altKey">,
): boolean =>
  event.key.toLowerCase() === "k" &&
  (event.metaKey || event.ctrlKey) &&
  !event.altKey;

/** Search every product area. Enter opens the full results page. */
export const GlobalSearchBox = ({
  defaultValue = "",
  className,
  autoFocus = false,
  live = true,
}: GlobalSearchBoxProps) => {
  const router = useRouter();
  const inputRef = useRef<HTMLInputElement>(null);
  const [text, setText] = useState(defaultValue);
  const [results, setResults] = useState<{
    query: string;
    groups: SearchGroupItem[];
  } | null>(null);
  const [open, setOpen] = useState(false);
  const query = text.split(/\s+/).filter(Boolean).join(" ");

  useEffect(() => {
    if (!live) return;
    const onKey = (event: KeyboardEvent) => {
      if (!isSearchShortcut(event)) return;
      event.preventDefault();
      const input = inputRef.current;
      // Hidden on small screens: open the search page instead.
      if (input && input.offsetParent !== null) input.focus();
      else router.push(SEARCH_PATH);
    };
    document.addEventListener("keydown", onKey);
    return () => document.removeEventListener("keydown", onKey);
  }, [live, router]);

  useEffect(() => {
    if (!live || query.length < SEARCH_MIN_LENGTH) return;
    let cancelled = false;
    const timer = setTimeout(async () => {
      // Loaded lazily so pages that only render the box skip auth code.
      const { searchEverything } = await import(
        "@/cloudsneeker/actions/global-search"
      );
      const response = await searchEverything(query);
      if (!cancelled) {
        setResults({ query, groups: toSearchGroups(response, query) });
      }
    }, SEARCH_DEBOUNCE_MS);
    return () => {
      cancelled = true;
      clearTimeout(timer);
    };
  }, [live, query]);

  const groups =
    results && results.query === query
      ? results.groups.filter((group) => group.hits.length > 0)
      : [];
  const showResults =
    live && open && query.length >= SEARCH_MIN_LENGTH && results !== null;

  return (
    <form
      method="get"
      action={SEARCH_PATH}
      role="search"
      className={cn("relative w-full", className)}
      onBlur={(event) => {
        if (!event.currentTarget.contains(event.relatedTarget)) setOpen(false);
      }}
    >
      <Search
        aria-hidden="true"
        className="text-text-neutral-tertiary pointer-events-none absolute top-1/2 left-2.5 size-4 -translate-y-1/2"
      />
      <Input
        ref={inputRef}
        type="search"
        name={SEARCH_PARAM}
        value={text}
        maxLength={SEARCH_MAX_LENGTH}
        placeholder={
          live
            ? "Search issues, resources, accounts (Ctrl K)"
            : "Search issues, resources, accounts, targets, policies"
        }
        aria-label="Search everything"
        aria-expanded={showResults}
        aria-controls={live ? "global-search-live" : undefined}
        autoComplete="off"
        autoFocus={autoFocus}
        className="h-9 pl-8"
        onChange={(event) => {
          setText(event.target.value);
          setOpen(true);
        }}
        onFocus={() => setOpen(true)}
        onKeyDown={(event) => {
          if (event.key === "Escape") setOpen(false);
        }}
      />
      {showResults ? (
        <div
          id="global-search-live"
          role="region"
          aria-label="Search results"
          aria-live="polite"
          className="bg-bg-neutral-primary border-border-neutral-secondary absolute top-full right-0 left-0 z-50 mt-1 max-h-[70vh] overflow-y-auto rounded-lg border p-2 shadow-lg"
        >
          {groups.length === 0 ? (
            <p className="text-text-neutral-secondary px-2 py-1 text-sm">
              Nothing matches “{query}”.
            </p>
          ) : (
            groups.map((group) => (
              <div key={group.kind} className="mb-2 last:mb-0">
                <p className="text-text-neutral-tertiary px-2 py-1 text-xs font-medium">
                  {group.label} · {group.count}
                </p>
                <ul>
                  {group.hits.slice(0, HITS_PER_GROUP).map((hit) => (
                    <li key={hit.id}>
                      <Link
                        href={hit.href}
                        className="hover:bg-bg-neutral-tertiary flex flex-col rounded px-2 py-1 text-sm"
                        onClick={() => setOpen(false)}
                      >
                        <span className="text-text-neutral-primary truncate">
                          {hit.title}
                        </span>
                        {hit.subtitle ? (
                          <span className="text-text-neutral-tertiary truncate text-xs">
                            {hit.subtitle}
                          </span>
                        ) : null}
                      </Link>
                    </li>
                  ))}
                </ul>
              </div>
            ))
          )}
          <Link
            href={`${SEARCH_PATH}?${new URLSearchParams({ [SEARCH_PARAM]: query }).toString()}`}
            className="text-text-neutral-secondary hover:text-text-neutral-primary block px-2 pt-2 text-xs underline underline-offset-2"
            onClick={() => setOpen(false)}
          >
            See all results
          </Link>
        </div>
      ) : null}
    </form>
  );
};
