"use client";

import { Search } from "lucide-react";
import { useRouter } from "next/navigation";
import { useEffect, useRef, useState } from "react";

import {
  SEARCH_MAX_LENGTH,
  SEARCH_MIN_LENGTH,
  SEARCH_PARAM,
  SEARCH_PATH,
} from "@/cloudsneeker/lib/global-search";
import { Input } from "@/components/shadcn";
import { cn } from "@/lib/utils";

export const SEARCH_DEBOUNCE_MS = 300;
const PAGE_INPUT_ID = "global-search-page-input";

interface GlobalSearchBoxProps {
  defaultValue?: string;
  className?: string;
  autoFocus?: boolean;
  /** The search page's own box: results follow the text as it is typed. */
  live?: boolean;
  /** Ctrl/Cmd+K focuses search from any page. Set on one box only. */
  shortcut?: boolean;
}

const searchHref = (text: string): string => {
  const query = text.split(/\s+/).filter(Boolean).join(" ");
  return query.length >= SEARCH_MIN_LENGTH
    ? `${SEARCH_PATH}?${new URLSearchParams({ [SEARCH_PARAM]: query })}`
    : SEARCH_PATH;
};

/** Search every product area: a GET form to the search page. */
export const GlobalSearchBox = ({
  defaultValue = "",
  className,
  autoFocus = false,
  live = false,
  shortcut = false,
}: GlobalSearchBoxProps) => {
  const router = useRouter();
  const inputRef = useRef<HTMLInputElement>(null);
  const [value, setValue] = useState(defaultValue);
  const [typed, setTyped] = useState(false);

  useEffect(() => {
    if (!live || !typed) return;
    const timer = setTimeout(
      () => router.replace(searchHref(value)),
      SEARCH_DEBOUNCE_MS,
    );
    return () => clearTimeout(timer);
  }, [live, typed, value, router]);

  useEffect(() => {
    if (!shortcut) return;
    const onKeyDown = (event: KeyboardEvent) => {
      if (event.key.toLowerCase() !== "k" || !(event.ctrlKey || event.metaKey))
        return;
      event.preventDefault();
      // The search page's box first, then this one if shown (hidden below lg).
      const target =
        (document.getElementById(PAGE_INPUT_ID) as HTMLInputElement | null) ??
        (inputRef.current?.offsetParent ? inputRef.current : null);
      if (target) {
        target.focus();
        target.select();
      } else {
        router.push(SEARCH_PATH);
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [shortcut, router]);

  return (
    <form
      method="get"
      action={SEARCH_PATH}
      role="search"
      className={cn("relative w-full", className)}
    >
      <Search
        aria-hidden="true"
        className="text-text-neutral-tertiary pointer-events-none absolute top-1/2 left-2.5 size-4 -translate-y-1/2"
      />
      <Input
        ref={inputRef}
        id={live ? PAGE_INPUT_ID : undefined}
        type="search"
        name={SEARCH_PARAM}
        value={value}
        onChange={(event) => {
          setValue(event.target.value);
          setTyped(true);
        }}
        maxLength={SEARCH_MAX_LENGTH}
        placeholder="Search findings, accounts, targets, policies"
        aria-label="Search everything"
        aria-keyshortcuts={shortcut ? "Control+K Meta+K" : undefined}
        autoFocus={autoFocus}
        className="h-9 pl-8"
      />
    </form>
  );
};
