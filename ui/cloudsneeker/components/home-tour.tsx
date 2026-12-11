"use client";

import { HelpCircle } from "lucide-react";
import { useEffect } from "react";

import { homeTour } from "@/cloudsneeker/tours/home.tour";
import { Button } from "@/components/shadcn";
import {
  Tooltip,
  TooltipContent,
  TooltipTrigger,
} from "@/components/shadcn/tooltip";
import { useDriverTour } from "@/lib/tours/use-driver-tour";

/** Opens the Home tour on a first visit; the "?" button replays it. */
export const HomeTour = () => {
  const { start } = useDriverTour(homeTour);
  // The tour opens while sections above it are still loading. driver.js
  // re-measures only on resize and scroll, so a layout shift left the
  // highlight on the wrong element. Re-fire resize while a tour is open.
  useEffect(() => {
    const observer = new ResizeObserver(() => {
      if (document.querySelector(".driver-popover")) {
        window.dispatchEvent(new Event("resize"));
      }
    });
    observer.observe(document.body);
    return () => observer.disconnect();
  }, []);
  return (
    <Tooltip>
      <TooltipTrigger asChild>
        <Button
          type="button"
          size="icon-sm"
          variant="ghost"
          aria-label="Take the tour"
          onClick={() => start()}
        >
          <HelpCircle aria-hidden="true" />
        </Button>
      </TooltipTrigger>
      <TooltipContent>Take the tour</TooltipContent>
    </Tooltip>
  );
};
