import { RotateCcw } from "lucide-react";

import { Button } from "@/components/shadcn";

interface SeekerChatErrorProps {
  detail?: string;
  onRetry: () => void;
}

/** Shown under the question that failed; the question stays in the thread. */
export function SeekerChatError({ detail, onRetry }: SeekerChatErrorProps) {
  return (
    <div
      role="alert"
      className="border-border-error-primary bg-bg-fail-secondary flex max-w-[80%] items-center gap-3 rounded-lg border px-4 py-2"
    >
      <div className="min-w-0 flex-1">
        <p className="text-text-error text-sm font-medium">
          Something went wrong.
        </p>
        {detail && (
          <p className="text-text-neutral-secondary mt-0.5 text-xs break-words">
            {detail}
          </p>
        )}
      </div>
      <Button variant="outline" size="sm" onClick={onRetry} className="gap-1">
        <RotateCcw className="size-3" />
        Retry
      </Button>
    </div>
  );
}
