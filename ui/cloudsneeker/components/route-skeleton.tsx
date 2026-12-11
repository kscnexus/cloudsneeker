import { Skeleton } from "@/components/shadcn/skeleton/skeleton";

const ROWS = 8;

/** Shown the instant a page starts loading: header, filters, table rows. */
export const RouteSkeleton = () => (
  <div
    className="flex flex-col gap-6 px-6 py-4"
    role="status"
    aria-live="polite"
    aria-label="Loading page"
  >
    <Skeleton className="h-8 w-64" />
    <div className="flex gap-3">
      <Skeleton className="h-9 w-40" />
      <Skeleton className="h-9 w-40" />
      <Skeleton className="h-9 w-24" />
    </div>
    <div className="flex flex-col gap-2">
      <Skeleton className="h-10 w-full" />
      {Array.from({ length: ROWS }, (_, row) => (
        <Skeleton key={row} className="h-12 w-full" />
      ))}
    </div>
  </div>
);
