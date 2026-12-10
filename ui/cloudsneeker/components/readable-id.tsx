"use client";

import { CodeSnippet } from "@/components/shadcn/code-snippet/code-snippet";
import {
  Tooltip,
  TooltipContent,
  TooltipTrigger,
} from "@/components/shadcn/tooltip";
import { cn } from "@/lib/utils";

interface ReadableIdProps {
  /** Full machine ID, shown in the tooltip and copied. */
  value: string;
  /** Readable name shown on screen. */
  label: string;
  className?: string;
}

/** Readable name on screen; the full ID in a tooltip with a copy button. */
export const ReadableId = ({ value, label, className }: ReadableIdProps) => {
  if (!value || value === label) {
    return <span className={className}>{label || value}</span>;
  }
  return (
    <Tooltip>
      <TooltipTrigger asChild>
        <span className={cn("cursor-help", className)}>{label}</span>
      </TooltipTrigger>
      <TooltipContent side="top" maxWidth="md">
        <div className="flex items-center gap-2">
          <span className="font-mono text-xs break-all">{value}</span>
          <CodeSnippet value={value} hideCode ariaLabel="Copy full ID" />
        </div>
      </TooltipContent>
    </Tooltip>
  );
};
