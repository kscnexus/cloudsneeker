"""One chat completion against a tenant's configured model provider.

Moved from ``services/custodian_ai.py`` (EB-089) so every server-side model
call shares one client path, and now returns token usage for the ledger.
Credentials come from the tenant's Seeker AI provider configuration through
the upstream helpers, so key handling and the OpenAI-compatible network guard
match the Seeker AI settings checks.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from api.models import LighthouseProviderConfiguration

PROVIDERS = LighthouseProviderConfiguration.LLMProviderChoices


class AiError(Exception):
    """A model call could not be made or failed; ``code`` is machine-readable."""

    def __init__(self, message: str, *, code: str, detail: str = "") -> None:
        super().__init__(message)
        self.code = code
        self.detail = detail or message


@dataclass(frozen=True)
class Completion:
    """Reply text and the token usage the provider reported."""

    text: str
    tokens_in: int = 0
    tokens_out: int = 0


def missing_credentials() -> AiError:
    return AiError(
        "Seeker AI credentials are incomplete. Check the provider in Seeker AI settings.",
        code="llm_not_configured",
    )


def call_model(
    config: Any,
    provider_type: str,
    model_id: str,
    messages: list[dict[str, str]],
    max_tokens: int,
) -> Completion:
    """Send ``messages`` to ``model_id`` and return the reply with usage.

    Raises:
        AiError: ``llm_not_configured`` when credentials are missing,
            ``llm_error`` when the provider call fails.
    """
    from tasks.jobs import lighthouse_providers as llm

    try:
        if provider_type == PROVIDERS.BEDROCK:
            creds = llm._extract_bedrock_credentials(config)
            if not creds:
                raise missing_credentials()
            return _bedrock_chat(
                llm._create_bedrock_client(creds, service_name="bedrock-runtime"),
                model_id,
                messages,
                max_tokens,
            )

        import openai

        if provider_type == PROVIDERS.OPENAI_COMPATIBLE:
            params = llm._extract_openai_compatible_params(config)
            if not params:
                raise missing_credentials()
            from cloudsneeker_api.llm_compat import openai_compatible_client_kwargs

            with llm._create_openai_compatible_http_client() as http_client:
                client = openai.OpenAI(
                    api_key=params["api_key"],
                    base_url=params["base_url"],
                    http_client=http_client,
                    **openai_compatible_client_kwargs(
                        params["base_url"], params["api_key"]
                    ),
                )
                response = client.chat.completions.create(
                    model=model_id, messages=messages, max_tokens=max_tokens
                )
            return _openai_completion(response)

        api_key = llm._extract_openai_api_key(config)
        if not api_key:
            raise missing_credentials()
        client = openai.OpenAI(api_key=api_key)
        response = client.chat.completions.create(
            model=model_id, messages=messages, max_completion_tokens=max_tokens
        )
        return _openai_completion(response)
    except AiError:
        raise
    except Exception as exc:  # noqa: BLE001 - provider SDKs raise many types
        detail = llm._extract_error_message(exc)
        raise AiError(
            f"Seeker AI could not complete the request: {detail}"[:500],
            code="llm_error",
            detail=detail,
        ) from exc


def _openai_completion(response: Any) -> Completion:
    usage = getattr(response, "usage", None)
    return Completion(
        text=response.choices[0].message.content or "",
        tokens_in=int(getattr(usage, "prompt_tokens", 0) or 0),
        tokens_out=int(getattr(usage, "completion_tokens", 0) or 0),
    )


def _bedrock_chat(
    client: Any, model_id: str, messages: list[dict[str, str]], max_tokens: int
) -> Completion:
    system = [
        {"text": item["content"]} for item in messages if item["role"] == "system"
    ]
    conversation = [
        {"role": item["role"], "content": [{"text": item["content"]}]}
        for item in messages
        if item["role"] != "system"
    ]
    response = client.converse(
        modelId=model_id,
        system=system,
        messages=conversation,
        inferenceConfig={"maxTokens": max_tokens},
    )
    blocks = response.get("output", {}).get("message", {}).get("content", [])
    usage = response.get("usage") or {}
    return Completion(
        text="".join(block.get("text", "") for block in blocks),
        tokens_in=int(usage.get("inputTokens") or 0),
        tokens_out=int(usage.get("outputTokens") or 0),
    )
