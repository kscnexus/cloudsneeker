import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { beforeEach, describe, expect, it, vi } from "vitest";

const chat = vi.hoisted(() => ({
  state: {} as Record<string, unknown>,
}));

vi.mock("@ai-sdk/react", () => ({ useChat: () => chat.state }));
vi.mock("@/actions/lighthouse-v1/lighthouse", () => ({
  getLighthouseModelIds: vi.fn().mockResolvedValue({ data: [] }),
}));
vi.mock("streamdown", () => ({
  Streamdown: ({ children }: { children: string }) => <div>{children}</div>,
  defaultRehypePlugins: {},
}));

import { Chat } from "./chat";

const question = {
  id: "u1",
  role: "user",
  parts: [{ type: "text", text: "Are there any exposed S3 buckets?" }],
};

const renderChat = (connectedProviders = ["aws"]) =>
  render(
    <Chat
      hasConfig
      providers={[
        {
          id: "openai",
          name: "OpenAI",
          models: [{ id: "gpt-5.2", name: "gpt-5.2" }],
        },
      ]}
      defaultProviderId="openai"
      defaultModelId="gpt-5.2"
      connectedProviders={connectedProviders}
    />,
  );

describe("Seeker AI chat", () => {
  beforeEach(() => {
    chat.state = {
      messages: [],
      status: "ready",
      error: undefined,
      sendMessage: vi.fn(),
      setMessages: vi.fn(),
      regenerate: vi.fn(),
      stop: vi.fn(),
    };
  });

  it("suggests only connected providers and sends the card text", async () => {
    renderChat(["aws"]);

    expect(screen.queryByText(/Kubernetes/)).not.toBeInTheDocument();
    await userEvent.click(
      screen.getByText("Are there any exposed S3 buckets in my AWS accounts?"),
    );
    expect(chat.state.sendMessage).toHaveBeenCalledWith({
      text: "Are there any exposed S3 buckets in my AWS accounts?",
    });
  });

  it("keeps a failed question in the thread with a Retry", async () => {
    chat.state = {
      ...chat.state,
      messages: [question],
      status: "error",
      error: new Error("network error"),
    };
    renderChat();

    expect(
      screen.getByText("Are there any exposed S3 buckets?"),
    ).toBeInTheDocument();
    expect(screen.getByText("Something went wrong.")).toBeInTheDocument();
    expect(
      screen.getByRole("button", { name: "Send message" }),
    ).toBeInTheDocument();

    await userEvent.click(screen.getByRole("button", { name: /Retry/ }));
    expect(chat.state.regenerate).toHaveBeenCalled();
  });

  it("shows a distinct Stop button while answering", () => {
    chat.state = { ...chat.state, messages: [question], status: "streaming" };
    renderChat();

    expect(
      screen.getByRole("button", { name: "Stop generating" }),
    ).toBeEnabled();
    expect(
      screen.queryByRole("button", { name: "Send message" }),
    ).not.toBeInTheDocument();
  });

  it("names the selected model in plain words", () => {
    renderChat();

    expect(screen.getByText("GPT-5.2")).toBeInTheDocument();
  });
});
