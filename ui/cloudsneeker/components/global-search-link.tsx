import { Search } from "lucide-react";
import Link from "next/link";

import { SEARCH_PATH } from "@/cloudsneeker/lib/global-search";
import { Button } from "@/components/shadcn";

/** Search button for small screens, where the search box is hidden. */
export const GlobalSearchLink = ({ className }: { className?: string }) => (
  <Button asChild size="icon" variant="ghost" className={className}>
    <Link href={SEARCH_PATH} aria-label="Search">
      <Search aria-hidden="true" />
    </Link>
  </Button>
);
