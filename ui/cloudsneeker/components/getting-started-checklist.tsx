"use client";

import { CheckCircle2, Circle, X } from "lucide-react";
import Link from "next/link";
import { useEffect, useState } from "react";

import {
  GETTING_STARTED_DISMISSED_KEY,
  GETTING_STARTED_OPENED_KEY,
  type GettingStartedFacts,
  gettingStartedSteps,
  parseOpenedSteps,
} from "@/cloudsneeker/lib/getting-started";
import { Button } from "@/components/shadcn";
import { cn } from "@/lib/utils";

import { SectionCard } from "./section-card";

export const GettingStartedChecklist = ({
  facts,
}: {
  facts: GettingStartedFacts;
}) => {
  // Hidden until local state is read, so a dismissed card never flashes.
  const [stored, setStored] = useState<{
    dismissed: boolean;
    opened: string[];
  } | null>(null);

  useEffect(() => {
    setStored({
      dismissed:
        window.localStorage.getItem(GETTING_STARTED_DISMISSED_KEY) === "1",
      opened: parseOpenedSteps(
        window.localStorage.getItem(GETTING_STARTED_OPENED_KEY),
      ),
    });
  }, []);

  if (!stored || stored.dismissed) return null;
  const steps = gettingStartedSteps(facts, stored.opened);
  const done = steps.filter((step) => step.done).length;
  if (done === steps.length) return null;

  const dismiss = () => {
    window.localStorage.setItem(GETTING_STARTED_DISMISSED_KEY, "1");
    setStored({ ...stored, dismissed: true });
  };
  const markOpened = (id: string) => {
    if (stored.opened.includes(id)) return;
    const opened = [...stored.opened, id];
    window.localStorage.setItem(
      GETTING_STARTED_OPENED_KEY,
      JSON.stringify(opened),
    );
    setStored({ ...stored, opened });
  };

  return (
    <SectionCard
      title="Getting started"
      description={`${done} of ${steps.length} done`}
      className="mb-6"
      actions={
        <Button
          size="icon-sm"
          variant="ghost"
          aria-label="Dismiss getting started"
          onClick={dismiss}
        >
          <X aria-hidden="true" />
        </Button>
      }
    >
      <ol className="grid gap-2 sm:grid-cols-2 lg:grid-cols-3">
        {steps.map((step) => (
          <li key={step.id}>
            <Link
              href={step.href}
              onClick={() => markOpened(step.id)}
              className={cn(
                "hover:bg-bg-neutral-tertiary flex items-center gap-2 rounded-md px-2 py-1.5 text-sm",
                step.done && "text-text-neutral-tertiary line-through",
              )}
            >
              {step.done ? (
                <CheckCircle2
                  aria-hidden="true"
                  className="text-text-success-primary size-4 shrink-0"
                />
              ) : (
                <Circle aria-hidden="true" className="size-4 shrink-0" />
              )}
              <span>{step.label}</span>
              <span className="sr-only">{step.done ? "(done)" : ""}</span>
            </Link>
          </li>
        ))}
      </ol>
    </SectionCard>
  );
};
