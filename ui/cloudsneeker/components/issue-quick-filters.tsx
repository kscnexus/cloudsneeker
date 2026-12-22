"use client";

import { Bookmark, SlidersHorizontal, X } from "lucide-react";
import Link from "next/link";
import { usePathname, useRouter, useSearchParams } from "next/navigation";
import { type ReactNode, useEffect, useState } from "react";

import {
  activeFilterCount,
  addSavedView,
  isQuickFilterOn,
  parseSavedViews,
  QUICK_FILTERS,
  SAVED_VIEWS_KEY,
  type SavedView,
  toggleQuickFilter,
} from "@/cloudsneeker/lib/issue-quick-filters";
import { Button, Input } from "@/components/shadcn";
import {
  Sheet,
  SheetContent,
  SheetHeader,
  SheetTitle,
  SheetTrigger,
} from "@/components/shadcn/sheet/sheet";
import { cn } from "@/lib/utils";

const CHIP_CLASS =
  "border-border-neutral-secondary text-text-neutral-secondary hover:bg-bg-neutral-tertiary inline-flex h-8 items-center gap-1 rounded-full border px-3 text-sm";
const CHIP_ON_CLASS =
  "border-button-primary bg-button-primary/10 text-text-neutral-primary";

/** Critical · High · New · Internet-facing chips, saved views, and the
 * button that opens every other filter in a side panel. */
export const IssueQuickFilters = ({ children }: { children: ReactNode }) => {
  const router = useRouter();
  const pathname = usePathname();
  const params = new URLSearchParams(useSearchParams().toString());
  const [views, setViews] = useState<SavedView[]>([]);
  const [naming, setNaming] = useState(false);
  const [name, setName] = useState("");

  useEffect(() => {
    setViews(parseSavedViews(window.localStorage.getItem(SAVED_VIEWS_KEY)));
  }, []);

  const storeViews = (next: SavedView[]) => {
    setViews(next);
    window.localStorage.setItem(SAVED_VIEWS_KEY, JSON.stringify(next));
  };

  const saveView = () => {
    const trimmed = name.trim();
    if (!trimmed) return;
    storeViews(
      addSavedView(views, {
        name: trimmed.slice(0, 40),
        query: params.toString(),
      }),
    );
    setName("");
    setNaming(false);
  };

  const filterCount = activeFilterCount(params);

  return (
    <div className="flex flex-col gap-3">
      <div
        role="group"
        aria-label="Quick filters"
        className="flex flex-wrap items-center gap-2"
      >
        {QUICK_FILTERS.map((filter) => {
          const on = isQuickFilterOn(params, filter);
          return (
            <button
              key={filter.id}
              type="button"
              aria-pressed={on}
              title={filter.hint}
              className={cn(CHIP_CLASS, on && CHIP_ON_CLASS)}
              onClick={() =>
                router.push(
                  `${pathname}?${toggleQuickFilter(params, filter).toString()}`,
                )
              }
            >
              {filter.label}
            </button>
          );
        })}
        <Sheet>
          <SheetTrigger asChild>
            <Button size="sm" variant="outline">
              <SlidersHorizontal className="size-4" aria-hidden="true" />
              All filters{filterCount > 0 ? ` (${filterCount})` : ""}
            </Button>
          </SheetTrigger>
          <SheetContent className="w-full overflow-y-auto sm:max-w-xl">
            <SheetHeader>
              <SheetTitle>All filters</SheetTitle>
            </SheetHeader>
            {/* Filter boxes size by window width; the panel is narrow, so cap them at two per row. */}
            <div className="p-4 sm:[&_.basis-full]:basis-[calc((100%-0.75rem)/2)]">
              {children}
            </div>
          </SheetContent>
        </Sheet>
        {naming ? (
          <span className="inline-flex items-center gap-2">
            <label className="sr-only" htmlFor="saved-view-name">
              Name this view
            </label>
            <Input
              id="saved-view-name"
              className="h-8 w-48"
              placeholder="Name this view"
              value={name}
              maxLength={40}
              autoFocus
              onChange={(event) => setName(event.target.value)}
              onKeyDown={(event) => {
                if (event.key === "Enter") saveView();
                if (event.key === "Escape") setNaming(false);
              }}
            />
            <Button size="sm" onClick={saveView} disabled={!name.trim()}>
              Save
            </Button>
          </span>
        ) : (
          <Button size="sm" variant="ghost" onClick={() => setNaming(true)}>
            <Bookmark className="size-4" aria-hidden="true" />
            Save view
          </Button>
        )}
      </div>
      {views.length > 0 ? (
        <ul
          aria-label="Saved views"
          className="flex flex-wrap items-center gap-2 text-sm"
        >
          <li className="text-text-neutral-tertiary text-xs">Saved views:</li>
          {views.map((view) => (
            <li key={view.name} className="inline-flex items-center">
              <Link
                href={`${pathname}?${view.query}`}
                className="underline underline-offset-2"
              >
                {view.name}
              </Link>
              <button
                type="button"
                aria-label={`Delete view ${view.name}`}
                className="text-text-neutral-tertiary hover:text-text-neutral-primary ml-1"
                onClick={() =>
                  storeViews(views.filter((item) => item.name !== view.name))
                }
              >
                <X className="size-3" aria-hidden="true" />
              </button>
            </li>
          ))}
        </ul>
      ) : null}
    </div>
  );
};
