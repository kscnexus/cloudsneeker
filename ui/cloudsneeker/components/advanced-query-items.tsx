"use client";

import {
  SelectGroup,
  SelectItem,
  SelectLabel,
  SelectSeparator,
} from "@/components/shadcn/select/select";
import type { AttackPathQuery } from "@/types/attack-paths";

/** The custom openCypher query, under an "Advanced" heading at the end. */
export const AdvancedQueryItems = ({
  queries,
}: {
  queries: AttackPathQuery[];
}) =>
  queries.length === 0 ? null : (
    <>
      <SelectSeparator />
      <SelectGroup>
        <SelectLabel>Advanced</SelectLabel>
        {queries.map((query) => (
          <SelectItem key={query.id} value={query.id} data-value={query.id}>
            <div className="flex flex-col gap-1">
              <span className="font-medium">{query.attributes.name}</span>
              <span className="text-xs text-gray-500">
                {query.attributes.short_description}
              </span>
            </div>
          </SelectItem>
        ))}
      </SelectGroup>
    </>
  );
