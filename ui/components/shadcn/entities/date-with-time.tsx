"use client"; // cloudsneeker-hook: needs useInBrowser

import { format, parseISO } from "date-fns";

import { formatShortRelative } from "@/cloudsneeker/lib/format"; // cloudsneeker-hook
import { useInBrowser } from "@/cloudsneeker/lib/use-in-browser"; // cloudsneeker-hook
import {
  Tooltip,
  TooltipContent,
  TooltipTrigger,
} from "@/components/shadcn/tooltip";
import { formatLocalTimeWithZone } from "@/lib/date-utils";
import { cn } from "@/lib/utils";

interface DateWithTimeProps {
  dateTime: string | null; // e.g., "2024-07-17T09:55:14.191475Z"
  showTime?: boolean;
  inline?: boolean;
}

export const DateWithTime = ({
  dateTime,
  showTime = true,
  inline = false,
}: DateWithTimeProps) => {
  const inBrowser = useInBrowser(); // cloudsneeker-hook: zone-dependent text only after hydration
  if (!dateTime) return <span>-</span>;

  try {
    const date = parseISO(dateTime);

    // Validate if the date is valid
    if (isNaN(date.getTime())) {
      return <span>-</span>;
    }

    const formattedDate = inBrowser ? format(date, "MMM dd, yyyy") : "";
    const timeWithZone = inBrowser ? formatLocalTimeWithZone(dateTime) : "";

    const fullText =
      showTime && timeWithZone
        ? `${formattedDate} ${timeWithZone}`
        : formattedDate;

    const content = (
      <div
        className={cn(
          "gap-1",
          inline
            ? "inline-flex flex-row items-center overflow-hidden"
            : "flex flex-col",
        )}
      >
        <span
          className={cn(
            "text-text-neutral-primary text-sm whitespace-nowrap",
            inline && "truncate",
          )}
        >
          {formattedDate}
        </span>
        {showTime && timeWithZone && (
          <span
            className={cn(
              "text-text-neutral-tertiary text-xs font-medium whitespace-nowrap",
              inline && "truncate",
            )}
            title={fullText}
          >
            {/* cloudsneeker-hook: relative time in tables, exact time on hover */}
            {formatShortRelative(dateTime) || timeWithZone}
          </span>
        )}
      </div>
    );

    if (inline) {
      return (
        <Tooltip>
          <TooltipTrigger asChild>
            <div className="min-w-0 overflow-hidden">{content}</div>
          </TooltipTrigger>
          <TooltipContent>{fullText}</TooltipContent>
        </Tooltip>
      );
    }

    return content;
  } catch {
    return <span>-</span>;
  }
};
