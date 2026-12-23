import { afterEach, describe, expect, it, vi } from "vitest";

const mocks = vi.hoisted(() => ({
  auth: vi.fn(),
  getTenantConfig: vi.fn(),
  initLighthouseWorkflow: vi.fn(),
}));

vi.mock("server-only", () => ({}));
vi.mock("@sentry/nextjs", () => ({ captureException: vi.fn() }));
vi.mock("@/auth.config", () => ({ auth: mocks.auth }));
vi.mock("@/cloudsneeker/lib/seeker-ai-allowance", () => ({
  seekerAiAllowanceResponse: vi.fn().mockResolvedValue(null),
}));
vi.mock("@/actions/lighthouse-v1/lighthouse", () => ({
  getTenantConfig: mocks.getTenantConfig,
}));
vi.mock("@/lib/lighthouse-v1/data", () => ({
  getCurrentDataSection: vi.fn().mockResolvedValue(""),
}));
vi.mock("@/lib/lighthouse-v1/workflow", () => ({
  initLighthouseWorkflow: mocks.initLighthouseWorkflow,
}));

import { maxDuration, POST } from "./route";

const request = () =>
  new Request("http://localhost/api/lighthouse/analyst", {
    method: "POST",
    body: JSON.stringify({
      messages: [
        { id: "1", role: "user", parts: [{ type: "text", text: "hi" }] },
      ],
    }),
  });

const readAll = async (response: Response) =>
  new Response(response.body).text();

describe("POST /api/lighthouse/analyst", () => {
  afterEach(() => vi.clearAllMocks());

  it("allows long agent runs", () => {
    expect(maxDuration).toBe(300);
  });

  it("starts the stream before the slow setup finishes", async () => {
    mocks.auth.mockResolvedValue({ accessToken: "token" });
    mocks.getTenantConfig.mockReturnValue(new Promise(() => {}));

    const response = await POST(request());
    const reader = response.body!.getReader();
    const first = new TextDecoder().decode((await reader.read()).value);

    expect(response.status).toBe(200);
    expect(first).toContain('"type":"text-start"');
    await reader.cancel();
  });

  it("streams tool steps and text from the agent", async () => {
    mocks.auth.mockResolvedValue({ accessToken: "token" });
    mocks.getTenantConfig.mockResolvedValue({});
    mocks.initLighthouseWorkflow.mockResolvedValue({
      streamEvents: async function* () {
        yield {
          event: "on_tool_start",
          name: "execute_tool",
          data: { input: { input: '{"toolName":"prowler_list_providers"}' } },
        };
        yield {
          event: "on_chat_model_stream",
          tags: ["lighthouse-agent"],
          data: { chunk: { content: "Done" } },
        };
      },
    });

    const body = await readAll(await POST(request()));

    expect(body).toContain('"tool":"prowler_list_providers"');
    expect(body).toContain('"delta":"Done"');
  });

  it("reports a setup failure inside the stream", async () => {
    mocks.auth.mockResolvedValue({ accessToken: "token" });
    mocks.getTenantConfig.mockResolvedValue({});
    mocks.initLighthouseWorkflow.mockRejectedValue(new Error("MCP down"));

    const body = await readAll(await POST(request()));

    expect(body).toContain("[LIGHTHOUSE_ANALYST_ERROR]: MCP down");
  });
});
