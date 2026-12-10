import { describe, expect, it, vi } from "vitest";

import {
  friendlyModelName,
  SEEKER_HEARTBEAT_MS,
  seekerStepHeader,
  seekerStepLabel,
  seekerSuggestions,
  startSeekerHeartbeat,
  withoutFailedReply,
} from "./seeker-chat";

describe("seekerSuggestions", () => {
  it("only offers provider-specific prompts for connected providers", () => {
    const prompts = seekerSuggestions(["aws"]);

    expect(prompts).toHaveLength(4);
    expect(prompts.join(" ")).not.toMatch(/Kubernetes|Azure|Google Cloud/);
    expect(prompts).toContain(
      "Are there any exposed S3 buckets in my AWS accounts?",
    );
  });

  it("fills with general prompts when nothing is connected", () => {
    const prompts = seekerSuggestions([]);

    expect(prompts).toHaveLength(4);
    expect(prompts.join(" ")).not.toMatch(/AWS|S3|Kubernetes|Azure/);
  });

  it("includes Kubernetes prompts once a cluster is connected", () => {
    expect(seekerSuggestions(["kubernetes"]).join(" ")).toMatch(/Kubernetes/);
  });
});

describe("friendlyModelName", () => {
  it.each([
    ["gpt-5.2", "gpt-5.2", "GPT-5.2"],
    ["gpt-4o-mini-2024-07-18", "gpt-4o-mini-2024-07-18", "GPT-4o Mini"],
    ["o3-mini", "o3-mini", "o3 Mini"],
    ["anthropic.claude-sonnet-4-5", "Claude Sonnet 4.5", "Claude Sonnet 4.5"],
  ])("%s → %s", (id, name, expected) => {
    expect(friendlyModelName(id, name)).toBe(expected);
  });
});

describe("tool steps", () => {
  const event = (
    action: "tool_start" | "tool_complete",
    metaTool: string,
    tool: string | null,
  ) => ({ action, metaTool, tool });

  it("labels a tool call in plain words", () => {
    expect(
      seekerStepLabel("execute_tool", "cloudsneeker_search_security_findings"),
    ).toBe("Querying findings");
    expect(seekerStepLabel("execute_tool", "prowler_app_list_providers")).toBe(
      "Listing providers",
    );
    expect(seekerStepLabel("describe_tool", "prowler_list_providers")).toBe(
      "Reading the providers tool",
    );
  });

  it("shows the running step and how many tools were used while streaming", () => {
    const events = [
      event("tool_complete", "execute_tool", "prowler_list_providers"),
      event("tool_complete", "execute_tool", "prowler_get_finding_details"),
      event("tool_complete", "execute_tool", "prowler_list_scans"),
      event("tool_start", "execute_tool", "prowler_search_security_findings"),
    ];

    expect(seekerStepHeader(true, events)).toBe(
      "Querying findings… 3 tools used",
    );
    expect(seekerStepHeader(true, [])).toBe("Thinking…");
    expect(seekerStepHeader(false, events)).toBe("3 tools used");
  });
});

describe("withoutFailedReply", () => {
  const user = {
    id: "u",
    role: "user" as const,
    parts: [{ type: "text", text: "hi" }],
  };

  it("keeps the question and drops an empty or error reply", () => {
    const empty = {
      id: "a",
      role: "assistant" as const,
      parts: [{ type: "text", text: "" }],
    };
    const error = {
      id: "b",
      role: "assistant" as const,
      parts: [{ type: "text", text: "[LIGHTHOUSE_ANALYST_ERROR]: boom" }],
    };

    expect(withoutFailedReply([user, empty])).toEqual([user]);
    expect(withoutFailedReply([user, error])).toEqual([user]);
  });

  it("keeps a reply that has text", () => {
    const reply = {
      id: "c",
      role: "assistant" as const,
      parts: [{ type: "text", text: "ok" }],
    };

    expect(withoutFailedReply([user, reply])).toEqual([user, reply]);
  });
});

describe("startSeekerHeartbeat", () => {
  it("sends transient chunks and stops once the stream is closed", () => {
    vi.useFakeTimers();
    const enqueue = vi.fn();
    startSeekerHeartbeat({ enqueue });

    vi.advanceTimersByTime(SEEKER_HEARTBEAT_MS);
    expect(enqueue).toHaveBeenCalledWith({
      type: "data-heartbeat",
      data: {},
      transient: true,
    });

    enqueue.mockImplementation(() => {
      throw new TypeError("Invalid state: Controller is already closed");
    });
    vi.advanceTimersByTime(SEEKER_HEARTBEAT_MS * 3);
    expect(enqueue).toHaveBeenCalledTimes(2);
    vi.useRealTimers();
  });
});
