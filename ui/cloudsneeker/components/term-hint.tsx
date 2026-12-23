"use client";

import { Info } from "lucide-react";

import { termHint } from "@/cloudsneeker/terms";
import {
  Tooltip,
  TooltipContent,
  TooltipTrigger,
} from "@/components/shadcn/tooltip";

/** ⓘ next to a score, column header or term; nothing when no hint exists. */
export const TermHint = ({ label }: { label: string }) => {
  const hint = termHint(label);
  if (!hint) return null;
  return (
    <Tooltip>
      <TooltipTrigger asChild>
        <button
          type="button"
          aria-label={`What is ${label.toLowerCase()}?`}
          className="text-text-neutral-tertiary hover:text-text-neutral-primary inline-flex shrink-0 items-center align-middle"
        >
          <Info aria-hidden="true" className="size-3.5" />
        </button>
      </TooltipTrigger>
      <TooltipContent className="max-w-64 text-xs font-normal whitespace-normal">
        {hint}
      </TooltipContent>
    </Tooltip>
  );
};
