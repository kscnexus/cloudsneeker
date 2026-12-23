"use client";

import { Info } from "lucide-react";

import { FOCUS_RING_CLASS } from "@/cloudsneeker/lib/ui-classes";
import {
  Tooltip,
  TooltipContent,
  TooltipTrigger,
} from "@/components/shadcn/tooltip";
import { cn } from "@/lib/utils";

/** ⓘ button that explains how a score or count is calculated. */
export const InfoTip = ({
  label,
  text,
  className,
}: {
  /** Name of the figure, read as "How <label> is calculated". */
  label: string;
  text: string;
  className?: string;
}) => (
  <Tooltip>
    <TooltipTrigger asChild>
      <button
        type="button"
        aria-label={`How ${label} is calculated`}
        className={cn(
          "text-text-neutral-tertiary hover:text-text-neutral-primary inline-flex size-5 shrink-0 items-center justify-center rounded-full transition-colors",
          FOCUS_RING_CLASS,
          className,
        )}
      >
        <Info aria-hidden="true" className="size-3.5" />
      </button>
    </TooltipTrigger>
    <TooltipContent maxWidth="md" className="break-normal">
      {text}
    </TooltipContent>
  </Tooltip>
);
