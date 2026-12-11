import Link from "next/link";

import { SEARCH_PARAM, SEARCH_PATH } from "@/cloudsneeker/lib/global-search";
import { TERMS } from "@/cloudsneeker/terms";
import { Button } from "@/components/shadcn";

/** Example searches that usually find something. */
export const SEARCH_SUGGESTIONS = ["s3 public", "root mfa", "encryption"];

const searchHref = (query: string) =>
  `${SEARCH_PATH}?${new URLSearchParams({ [SEARCH_PARAM]: query }).toString()}`;

/** Next steps when a search finds nothing: example searches or Ask AI. */
export const SearchEmptyActions = ({ query }: { query: string }) => (
  <div className="flex flex-col items-center gap-3">
    <div className="flex flex-wrap justify-center gap-2 text-sm">
      <span className="text-text-neutral-secondary">Try</span>
      {SEARCH_SUGGESTIONS.map((suggestion) => (
        <Link
          key={suggestion}
          href={searchHref(suggestion)}
          className="underline underline-offset-2"
        >
          {suggestion}
        </Link>
      ))}
    </div>
    <Button asChild size="sm" variant="outline">
      <Link
        href={`/lighthouse?${new URLSearchParams({ prompt: `Find ${query} in my workspace` }).toString()}`}
      >
        {TERMS.askAi} about “{query}”
      </Link>
    </Button>
  </div>
);
