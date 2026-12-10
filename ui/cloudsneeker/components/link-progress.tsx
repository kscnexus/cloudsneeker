"use client";

import { useEffect } from "react";

import { startProgress } from "@/components/shadcn/navigation-progress";

/** True for a plain left click on a same-site link to another page. */
export const startsNavigation = (
  event: Pick<
    MouseEvent,
    | "button"
    | "metaKey"
    | "ctrlKey"
    | "shiftKey"
    | "altKey"
    | "defaultPrevented"
  >,
  anchor: Pick<HTMLAnchorElement, "href" | "target" | "hasAttribute">,
  current: URL,
): boolean => {
  if (event.defaultPrevented || event.button !== 0) return false;
  if (event.metaKey || event.ctrlKey || event.shiftKey || event.altKey) {
    return false;
  }
  if (anchor.hasAttribute("download")) return false;
  if (anchor.target && anchor.target !== "_self") return false;
  let next: URL;
  try {
    next = new URL(anchor.href, current);
  } catch {
    return false;
  }
  if (next.origin !== current.origin) return false;
  return next.pathname !== current.pathname || next.search !== current.search;
};

/**
 * Starts the top progress bar the moment a link is clicked; the bar
 * completes when the URL changes (NavigationProgress).
 */
export const LinkProgress = () => {
  useEffect(() => {
    const onClick = (event: MouseEvent) => {
      const anchor = (event.target as Element | null)?.closest?.("a[href]");
      if (!(anchor instanceof HTMLAnchorElement)) return;
      if (startsNavigation(event, anchor, new URL(window.location.href))) {
        startProgress();
      }
    };
    // Bubble phase, so handlers that cancel the click run first.
    document.addEventListener("click", onClick);
    return () => document.removeEventListener("click", onClick);
  }, []);
  return null;
};
