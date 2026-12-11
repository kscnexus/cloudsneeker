// First-visit tour of Home (T23): grade, the issues to fix first, one fix
// card, then Ask AI. Built on the upstream tour engine (`lib/tours`).
import {
  defineTour,
  TOUR_STEP_ALIGNMENTS,
  TOUR_STEP_SIDES,
} from "@/lib/tours/tour-types";

import { TERMS } from "../terms";

export const HOME_TOUR_TARGETS = {
  GRADE: "grade",
  FIX_FIRST: "fix-first",
  FIX_CARD: "fix-card",
  ASK_AI: "ask-ai",
} as const;

export type HomeTourTarget =
  (typeof HOME_TOUR_TARGETS)[keyof typeof HOME_TOUR_TARGETS];

export const homeTour = defineTour<HomeTourTarget>({
  id: "cloudsneeker-home",
  version: 1,
  coversFiles: [
    "ui/cloudsneeker/components/home-today.tsx",
    "ui/cloudsneeker/components/home-tour.tsx",
  ],
  steps: [
    {
      target: HOME_TOUR_TARGETS.GRADE,
      side: TOUR_STEP_SIDES.BOTTOM,
      align: TOUR_STEP_ALIGNMENTS.START,
      title: "Your grade",
      description:
        "One letter for how exposed you are today, from your latest scans. It rises as you fix issues.",
    },
    {
      target: HOME_TOUR_TARGETS.FIX_FIRST,
      side: TOUR_STEP_SIDES.TOP,
      align: TOUR_STEP_ALIGNMENTS.START,
      title: "Fix these first",
      description: `The open ${TERMS.issues.toLowerCase()} that carry the most risk. Start at the top.`,
    },
    {
      target: HOME_TOUR_TARGETS.FIX_CARD,
      side: TOUR_STEP_SIDES.BOTTOM,
      align: TOUR_STEP_ALIGNMENTS.START,
      title: "Open one to fix it",
      description:
        "Each card says how many items are affected. “See how to fix” opens the steps.",
    },
    {
      target: HOME_TOUR_TARGETS.ASK_AI,
      side: TOUR_STEP_SIDES.BOTTOM,
      align: TOUR_STEP_ALIGNMENTS.END,
      title: TERMS.askAi,
      description:
        "Stuck? Ask in plain words what to fix first or how to fix an issue.",
    },
  ],
});
