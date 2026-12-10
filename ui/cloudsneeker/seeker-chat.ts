import { canonicalToolName } from "@/cloudsneeker/lighthouse-tools";
import {
  CHAIN_OF_THOUGHT_ACTIONS,
  ERROR_PREFIX,
  META_TOOLS,
  SKILL_PREFIX,
} from "@/lib/lighthouse-v1/constants";
import type { ChainOfThoughtData, Message } from "@/lib/lighthouse-v1/types";

const SUGGESTION_COUNT = 4;

/** Suggested first questions; `provider` limits one to tenants that connected it. */
const SUGGESTIONS: { prompt: string; provider?: string }[] = [
  {
    prompt: "Are there any exposed S3 buckets in my AWS accounts?",
    provider: "aws",
  },
  {
    prompt: "Which AWS IAM users have full admin access?",
    provider: "aws",
  },
  {
    prompt: "Which Azure storage accounts allow public access?",
    provider: "azure",
  },
  {
    prompt: "Which Google Cloud projects have public storage buckets?",
    provider: "gcp",
  },
  {
    prompt: "What is the CIS compliance status of my Kubernetes cluster?",
    provider: "kubernetes",
  },
  { prompt: "What are my most critical findings right now?" },
  { prompt: "Summarize my security posture across all modules." },
  { prompt: "Which compliance framework has the most failed requirements?" },
  { prompt: "What should I fix first, and why?" },
];

export const seekerSuggestions = (connectedProviders: string[]): string[] =>
  SUGGESTIONS.filter(
    ({ provider }) => !provider || connectedProviders.includes(provider),
  )
    .slice(0, SUGGESTION_COUNT)
    .map(({ prompt }) => prompt);

const DATE_SUFFIX = /-(\d{4}-\d{2}-\d{2}|\d{8})$/;
const capitalize = (word: string) =>
  /^[a-z]+$/.test(word) ? word[0].toUpperCase() + word.slice(1) : word;

/** A readable model label when the provider only gives the raw id. */
export const friendlyModelName = (id: string, name: string): string => {
  if (name && name !== id) return name;
  const [first, ...rest] = id.replace(DATE_SUFFIX, "").split("-");
  const head =
    first === "gpt" && rest.length ? `GPT-${rest.shift()}` : capitalize(first);
  return [head, ...rest.map(capitalize)].join(" ");
};

const VERBS: Record<string, string> = {
  search: "Querying",
  semantic: "Searching",
  get: "Fetching",
  list: "Listing",
  describe: "Describing",
  run: "Running",
};

const toolWords = (tool: string) =>
  canonicalToolName(tool)
    .replace(/^prowler_(app_|hub_|docs_)?/, "")
    .split("_");

/** Plain-words label for one tool step, e.g. "Querying findings". */
export const seekerStepLabel = (
  metaTool: string,
  tool: string | null,
): string => {
  if (!tool) return "Working";
  if (metaTool === META_TOOLS.LOAD_SKILL) {
    return `Loading the ${tool.replace(SKILL_PREFIX, "")} skill`;
  }
  const [verb, ...rest] = toolWords(tool);
  const subject = rest.filter((word) => word !== "security").join(" ");
  if (metaTool === META_TOOLS.DESCRIBE) {
    return `Reading the ${[verb, ...rest].slice(1).join(" ") || verb} tool`;
  }
  return VERBS[verb] ? `${VERBS[verb]} ${subject}` : toolWords(tool).join(" ");
};

const toolsUsed = (events: ChainOfThoughtData[]) => {
  const count = events.filter(
    (e) =>
      e.action === CHAIN_OF_THOUGHT_ACTIONS.COMPLETE &&
      e.metaTool === META_TOOLS.EXECUTE,
  ).length;
  return count === 1 ? "1 tool used" : `${count} tools used`;
};

/** Header for the tool steps: the running step while streaming, then a count. */
export const seekerStepHeader = (
  isStreaming: boolean,
  events: ChainOfThoughtData[],
): string => {
  if (!isStreaming) return toolsUsed(events);
  const current = events
    .slice()
    .reverse()
    .find((e) => e.action !== CHAIN_OF_THOUGHT_ACTIONS.PLANNING && e.tool);
  if (!current) return "Thinking…";
  return `${seekerStepLabel(current.metaTool, current.tool)}… ${toolsUsed(events)}`;
};

const replyText = (message: Message) =>
  message.parts
    .filter((part) => part.type === "text")
    .map((part) => part.text ?? "")
    .join("");

/** Drops a trailing reply that failed (empty or an error), keeping the question. */
export const withoutFailedReply = <T extends Message>(messages: T[]): T[] => {
  const last = messages.at(-1);
  if (last?.role !== "assistant") return messages;
  const text = replyText(last);
  return !text.trim() || text.includes(ERROR_PREFIX)
    ? messages.slice(0, -1)
    : messages;
};

export const SEEKER_HEARTBEAT_MS = 15_000;

interface ChunkController {
  enqueue: (chunk: unknown) => void;
}

/**
 * Sends a transient chunk while the agent waits on the model or a tool, so
 * proxies do not drop a silent stream. Stops itself once the stream closes.
 */
export const startSeekerHeartbeat = (controller: ChunkController) => {
  const timer = setInterval(() => {
    try {
      controller.enqueue({ type: "data-heartbeat", data: {}, transient: true });
    } catch {
      clearInterval(timer);
    }
  }, SEEKER_HEARTBEAT_MS);
  return timer;
};
