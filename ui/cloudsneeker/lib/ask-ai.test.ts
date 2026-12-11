import { describe, expect, it } from "vitest";

import { friendlyChatError, friendlyModelName, suggestionsFor } from "./ask-ai";

describe("ask AI", () => {
  it("suggests nothing about Kubernetes for an AWS-only workspace", () => {
    const suggestions = suggestionsFor(["aws"]).map((item) => item.action);
    expect(suggestions.some((text) => /kubernetes/i.test(text))).toBe(false);
    expect(suggestions[0]).toBe(
      "Are any S3 buckets in my AWS accounts public?",
    );
    expect(suggestions).toHaveLength(4);
  });

  it("falls back to general questions with nothing connected", () => {
    expect(suggestionsFor([]).map((item) => item.title)).toEqual([
      "What should I fix first",
      "Explain my most critical issue",
    ]);
  });

  it("turns model IDs into names", () => {
    expect(friendlyModelName("claude-sonnet-4-5-20250929")).toBe(
      "Claude Sonnet 4.5",
    );
    expect(friendlyModelName("gpt-4o-2024-08-06")).toBe("GPT-4o");
    expect(friendlyModelName("gpt-4o-mini")).toBe("GPT-4o mini");
    expect(friendlyModelName("GPT-4o (OpenAI)")).toBe("GPT-4o (OpenAI)");
  });

  it("explains network errors in plain words", () => {
    expect(friendlyChatError("network error")).toMatch(/took too long/);
    expect(friendlyChatError("429 Too Many Requests")).toMatch(/busy/);
    expect(friendlyChatError("Model refused")).toBe("Model refused");
  });
});
