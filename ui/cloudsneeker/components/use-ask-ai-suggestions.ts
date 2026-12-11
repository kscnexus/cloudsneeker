"use client";

import { useEffect, useState } from "react";

import {
  type AskAiSuggestion,
  suggestionsFor,
} from "@/cloudsneeker/lib/ask-ai";

/** Suggested questions for what is connected; general ones until loaded. */
export const useAskAiSuggestions = (): AskAiSuggestion[] => {
  const [types, setTypes] = useState<string[]>([]);
  useEffect(() => {
    let cancelled = false;
    void import("@/cloudsneeker/actions/ask-ai")
      .then(({ getConnectedProviderTypes }) => getConnectedProviderTypes())
      .then((loaded) => {
        if (!cancelled) setTypes(loaded);
      })
      .catch(() => undefined);
    return () => {
      cancelled = true;
    };
  }, []);
  return suggestionsFor(types);
};
