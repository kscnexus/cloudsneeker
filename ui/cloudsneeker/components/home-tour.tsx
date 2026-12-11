"use client";

import { HelpCircle } from "lucide-react";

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
