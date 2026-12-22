"use client";

import { useChat } from "@ai-sdk/react";
import { DefaultChatTransport } from "ai";
import { Plus, Square } from "lucide-react";
import { useRef, useState } from "react";

import { getLighthouseModelIds } from "@/actions/lighthouse-v1/lighthouse";
import { SeekerChatError } from "@/cloudsneeker/components/seeker-chat-error"; // cloudsneeker-hook
import {
  friendlyModelName,
  seekerSuggestions,
  withoutFailedReply,
} from "@/cloudsneeker/seeker-chat"; // cloudsneeker-hook
import {
  Conversation,
  ConversationContent,
  ConversationScrollButton,
} from "@/components/lighthouse-v1/ai-elements/conversation";
import {
  PromptInput,
  PromptInputBody,
  PromptInputSubmit,
  PromptInputTextarea,
  PromptInputToolbar,
  PromptInputTools,
} from "@/components/lighthouse-v1/ai-elements/prompt-input";
import {
  ERROR_PREFIX,
  MESSAGE_ROLES,
  MESSAGE_STATUS,
} from "@/components/lighthouse-v1/chat-utils";
import { Loader } from "@/components/lighthouse-v1/loader";
import { MessageItem } from "@/components/lighthouse-v1/message-item";
import {
  Button,
  Card,
  CardContent,
  CardDescription,
  CardHeader,
  CardTitle,
  Combobox,
  useToast,
} from "@/components/shadcn";
import { CustomLink } from "@/components/shadcn/custom/custom-link";
import { useMountEffect } from "@/hooks/use-mount-effect";
import type { LighthouseProvider } from "@/types/lighthouse-v1";

interface Model {
  id: string;
  name: string;
}

interface Provider {
  id: LighthouseProvider;
  name: string;
  models: Model[];
}

interface ChatProps {
  hasConfig: boolean;
  providers: Provider[];
  defaultProviderId?: LighthouseProvider;
  defaultModelId?: string;
  initialPrompt?: string;
  connectedProviders?: string[]; // cloudsneeker-hook: suggestions for connected providers only
}

interface SelectedModel {
  providerType: LighthouseProvider | "";
  modelId: string;
  modelName: string;
}

export const Chat = ({
  hasConfig,
  providers: initialProviders,
  defaultProviderId,
  defaultModelId,
  initialPrompt,
  connectedProviders = [],
}: ChatProps) => {
  const { toast } = useToast();
  const askAiSuggestions = useAskAiSuggestions(); // cloudsneeker-hook

  // Consolidated UI state
  const [uiState, setUiState] = useState<{
    inputValue: string;
  }>({
    inputValue: "",
  });

  // Error handling
  const [errorMessage, setErrorMessage] = useState<string | null>(null);

  // Provider and model management
  const [providers, setProviders] = useState<Provider[]>(initialProviders);
  const loadedProvidersRef = useRef<Set<LighthouseProvider>>(new Set());
  const [loadingProviders, setLoadingProviders] = useState<
    Set<LighthouseProvider>
  >(new Set());

  // Initialize selectedModel with defaults from props
  const [selectedModel, setSelectedModel] = useState<SelectedModel>(() => {
    const defaultProvider =
      initialProviders.find((p) => p.id === defaultProviderId) ||
      initialProviders[0];
    const defaultModel =
      defaultProvider?.models.find((m) => m.id === defaultModelId) ||
      defaultProvider?.models[0];

    return {
      providerType: defaultProvider?.id || "",
      modelId: defaultModel?.id || "",
      modelName: defaultModel?.name || "",
    };
  });

  // Keep ref in sync with selectedModel for stable access in callbacks
  const selectedModelRef = useRef(selectedModel);
  selectedModelRef.current = selectedModel;

  // Load models for all providers on mount
  useMountEffect(() => {
    initialProviders.forEach((provider) => {
      loadModelsForProvider(provider.id);
    });
  });

  // Load all models for a specific provider
  const loadModelsForProvider = async (providerType: LighthouseProvider) => {
    // Skip if already loaded
    if (loadedProvidersRef.current.has(providerType)) {
      return;
    }

    // Mark as loaded
    loadedProvidersRef.current.add(providerType);
    setLoadingProviders((prev) => new Set(prev).add(providerType));

    try {
      const response = await getLighthouseModelIds(providerType);

      if (response.errors) {
        console.error(
          `Error loading models for ${providerType}:`,
          response.errors,
        );
        return;
      }

      if (response.data && Array.isArray(response.data)) {
        // Use the model data directly from the API
        const models: Model[] = response.data;

        // Update the provider's models
        setProviders((prev) =>
          prev.map((p) => (p.id === providerType ? { ...p, models } : p)),
        );
      }
    } catch (error) {
      console.error(`Error loading models for ${providerType}:`, error);
      // Remove from loaded on error so it can be retried
      loadedProvidersRef.current.delete(providerType);
    } finally {
      setLoadingProviders((prev) => {
        const next = new Set(prev);
        next.delete(providerType);
        return next;
      });
    }
  };

  const {
    messages,
    sendMessage,
    status,
    error,
    setMessages,
    regenerate,
    stop,
  } = useChat({
    transport: new DefaultChatTransport({
      api: "/api/lighthouse/analyst",
      credentials: "same-origin",
      body: () => ({
        model: selectedModelRef.current.modelId,
        provider: selectedModelRef.current.providerType,
      }),
    }),
    experimental_throttle: 100,
    onFinish: ({ message }) => {
      // There is no specific way to output the error message from langgraph supervisor
      // Hence, all error messages are sent as normal messages with the prefix [LIGHTHOUSE_ANALYST_ERROR]:
      // Detect error messages sent from backend using specific prefix and display the error
      // Use includes() instead of startsWith() to catch errors that occur mid-stream (after text has been sent)
      const firstTextPart = message.parts.find((p) => p.type === "text");
      if (
        firstTextPart &&
        "text" in firstTextPart &&
        firstTextPart.text.includes(ERROR_PREFIX)
      ) {
        // Extract error text - handle both start-of-message and mid-stream errors
        const fullText = firstTextPart.text;
        const errorIndex = fullText.indexOf(ERROR_PREFIX);
        const errorText = fullText
          .substring(errorIndex + ERROR_PREFIX.length)
          .trim();
        setErrorMessage(errorText);
        // Remove error message from chat history
        setMessages((prev) =>
          prev.filter((m) => {
            const textPart = m.parts.find((p) => p.type === "text");
            return !(
              textPart &&
              "text" in textPart &&
              textPart.text.includes(ERROR_PREFIX)
            );
          }),
        );
      }
    },
    onError: (error) => {
      console.error("Chat error:", error);

      if (
        error?.message?.includes("<html>") &&
        error?.message?.includes("<title>403 Forbidden</title>")
      ) {
        setMessages(withoutFailedReply); // cloudsneeker-hook: keep the question in the thread
        setErrorMessage("403 Forbidden");
        return;
      }

      setMessages(withoutFailedReply); // cloudsneeker-hook: keep the question in the thread
      setErrorMessage(
        error?.message || "An error occurred. Please retry your message.",
      );
    },
  });

  const stopGeneration = () => {
    if (
      status === MESSAGE_STATUS.STREAMING ||
      status === MESSAGE_STATUS.SUBMITTED
    ) {
      stop();
    }
  };

  // Auto-send initial prompt from URL (e.g., finding context from drawer)
  const initialPromptSentRef = useRef(false);
  useMountEffect(() => {
    if (initialPrompt && !initialPromptSentRef.current) {
      initialPromptSentRef.current = true;
      sendMessage({ text: initialPrompt });
    }
  });

  // Handlers
  const handleNewChat = () => {
    setMessages([]);
    setErrorMessage(null);
    setUiState((prev) => ({ ...prev, inputValue: "" }));
  };

  const handleModelSelect = (
    providerType: LighthouseProvider,
    modelId: string,
    modelName: string,
  ) => {
    setSelectedModel({ providerType, modelId, modelName });
  };

  return (
    <div className="relative flex h-full min-w-0 flex-col overflow-hidden">
      {/* Header with New Chat button */}
      {messages.length > 0 && (
        <div className="border-border-neutral-secondary border-b px-2 py-3 sm:px-4">
          <div className="flex items-center justify-end">
            <Button
              aria-label="Start new chat"
              variant="outline"
              size="sm"
              onClick={handleNewChat}
              className="gap-1"
            >
              <Plus className="h-4 w-4" />
              New Chat
            </Button>
          </div>
        </div>
      )}

      {!hasConfig && (
        <div className="bg-bg-neutral-primary/80 absolute inset-0 z-50 flex items-center justify-center backdrop-blur-sm">
          <Card
            variant="base"
            padding="lg"
            className="max-w-md text-center shadow-lg"
          >
            <CardHeader>
              <CardTitle>LLM Provider Configuration Required</CardTitle>
              <CardDescription>
                Please configure an LLM provider to use Lighthouse AI.
              </CardDescription>
            </CardHeader>
            <CardContent>
              <CustomLink
                href="/lighthouse/settings"
                className="bg-button-primary hover:bg-button-primary/90 inline-flex items-center justify-center rounded-md px-4 py-2 text-black"
                target="_self"
                size="sm"
              >
                Configure Provider
              </CustomLink>
            </CardContent>
          </Card>
        </div>
      )}

      {messages.length === 0 && !errorMessage && !error ? (
        <div className="flex flex-1 items-center justify-center px-2 py-4 sm:p-4">
          <div className="w-full max-w-2xl">
            <h2 className="mb-4 text-center font-sans text-xl">Suggestions</h2>
            <div className="grid gap-2 sm:grid-cols-2">
              {/* cloudsneeker-hook: the card shows exactly the text it sends */}
              {seekerSuggestions(connectedProviders).map((prompt) => (
                <Button
                  key={prompt}
                  aria-label={`Send message: ${prompt}`}
                  onClick={() => {
                    sendMessage({ text: prompt });
                  }}
                  variant="outline"
                  className="flex h-auto w-full items-start justify-start rounded-xl px-4 py-3.5 text-left font-sans text-sm whitespace-normal"
                >
                  {prompt}
                </Button>
              ))}
            </div>
          </div>
        </div>
      ) : (
        <Conversation className="flex-1">
          <ConversationContent className="gap-4 px-2 py-4 sm:p-4">
            {messages.map((message, idx) => (
              <MessageItem
                key={`${message.id}-${idx}-${message.role}`}
                message={message}
                index={idx}
                isLastMessage={idx === messages.length - 1}
                status={status}
                onCopy={(text) => {
                  navigator.clipboard.writeText(text);
                  toast({
                    title: "Copied",
                    description: "Message copied to clipboard",
                  });
                }}
                onRegenerate={regenerate}
              />
            ))}
            {/* Show loader only if no assistant message exists yet */}
            {(status === MESSAGE_STATUS.SUBMITTED ||
              status === MESSAGE_STATUS.STREAMING) &&
              messages.length > 0 &&
              messages[messages.length - 1].role === MESSAGE_ROLES.USER && (
                <div className="flex justify-start">
                  <div className="bg-muted max-w-[80%] rounded-lg px-4 py-2">
                    <Loader size="default" text="Thinking..." />
                  </div>
                </div>
              )}
            {/* cloudsneeker-hook: inline error with Retry under the failed question */}
            {(error || errorMessage) &&
              status !== MESSAGE_STATUS.STREAMING &&
              status !== MESSAGE_STATUS.SUBMITTED && (
                <SeekerChatError
                  detail={errorMessage || error?.message}
                  onRetry={() => {
                    setErrorMessage(null);
                    regenerate();
                  }}
                />
              )}
          </ConversationContent>
          <ConversationScrollButton />
        </Conversation>
      )}

      <div className="mx-auto w-full px-4 pb-16 md:max-w-3xl md:pb-16">
        <PromptInput
          onSubmit={(message) => {
            if (
              status === MESSAGE_STATUS.STREAMING ||
              status === MESSAGE_STATUS.SUBMITTED
            ) {
              return;
            }
            if (message.text?.trim()) {
              setErrorMessage(null);
              sendMessage({
                text: message.text,
              });
              setUiState((prev) => ({ ...prev, inputValue: "" }));
            }
          }}
        >
          <PromptInputBody>
            <PromptInputTextarea
              placeholder="Type your message..."
              value={uiState.inputValue}
              onChange={(e) =>
                setUiState((prev) => ({ ...prev, inputValue: e.target.value }))
              }
            />
          </PromptInputBody>

          <PromptInputToolbar>
            <PromptInputTools>
              {/* Model Selector - Combobox */}
              <Combobox
                value={`${selectedModel.providerType}:${selectedModel.modelId}`}
                onValueChange={(value) => {
                  const separatorIndex = value.indexOf(":");
                  if (separatorIndex === -1) return;

                  const providerType = value.slice(
                    0,
                    separatorIndex,
                  ) as LighthouseProvider;
                  const modelId = value.slice(separatorIndex + 1);
                  const provider = providers.find((p) => p.id === providerType);
                  const model = provider?.models.find((m) => m.id === modelId);
                  if (provider && model) {
                    handleModelSelect(providerType, modelId, model.name);
                  }
                }}
                groups={providers.map((provider) => ({
                  heading: provider.name,
                  options: provider.models.map((model) => ({
                    value: `${provider.id}:${model.id}`,
                    label: friendlyModelName(model.id, model.name), // cloudsneeker-hook
                  })),
                }))}
                loading={loadingProviders.size > 0}
                loadingMessage="Loading models..."
                placeholder={
                  selectedModel.modelId
                    ? friendlyModelName(
                        selectedModel.modelId,
                        selectedModel.modelName,
                      ) // cloudsneeker-hook
                    : "Select model..."
                }
                searchPlaceholder="Search models..."
                emptyMessage="No model found."
                showSelectedFirst={true}
              />
            </PromptInputTools>

            {/* Submit Button */}
            {/* cloudsneeker-hook: an outlined square Stop while busy, a filled Send otherwise (never an X) */}
            <PromptInputSubmit
              {...(status === MESSAGE_STATUS.STREAMING ||
              status === MESSAGE_STATUS.SUBMITTED
                ? {
                    "aria-label": "Stop generating",
                    variant: "outline",
                    children: <Square className="size-3 fill-current" />,
                  }
                : { "aria-label": "Send message" })}
              type={
                status === MESSAGE_STATUS.STREAMING ||
                status === MESSAGE_STATUS.SUBMITTED
                  ? "button"
                  : "submit"
              }
              onClick={(event) => {
                if (
                  status === MESSAGE_STATUS.STREAMING ||
                  status === MESSAGE_STATUS.SUBMITTED
                ) {
                  event.preventDefault();
                  stopGeneration();
                }
              }}
              disabled={
                !uiState.inputValue?.trim() &&
                status !== MESSAGE_STATUS.STREAMING &&
                status !== MESSAGE_STATUS.SUBMITTED
              }
            />
          </PromptInputToolbar>
        </PromptInput>
      </div>
    </div>
  );
};

export default Chat;
