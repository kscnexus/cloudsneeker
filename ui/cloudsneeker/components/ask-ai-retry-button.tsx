"use client";

import { RotateCcw } from "lucide-react";

import { Button } from "@/components/shadcn";

/** Resends the last question after an error. */
export const AskAiRetryButton = ({ onRetry }: { onRetry: () => void }) => (
  <Button size="sm" variant="outline" className="mt-2" onClick={onRetry}>
    <RotateCcw className="size-4" aria-hidden="true" />
    Retry
  </Button>
);
