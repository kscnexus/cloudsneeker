# AI Runtime and Run Ledger

Every server-side model call goes through `api/src/backend/cloudsneeker_api/ai/` (EB-089). Seeker AI chat still runs in the web app and is metered by `POST /seeker-ai/requests` (EB-080); moving it onto the platform runtime is EB-099.

## Pieces

| File | What it does |
| --- | --- |
| `ai/ai_models.yaml` | Tiers (`fast`, `standard`, `advanced`) with output token caps, fallback order, models per provider and tier, prices per model, run limits. Model names live here only |
| `ai/config.py` | Loads and checks the file; `models_for()` returns the models to try, `cost_usd()` prices a call |
| `ai/providers.py` | One chat call to the tenant's configured provider (OpenAI, Bedrock, OpenAI-compatible including Claude) with token usage. Moved from `services/custodian_ai.py` |
| `ai/runtime.py` | `complete()` for one recorded model call, `run_agent()` for a tool loop with structured output, `resolve_llm_settings()`, the agent registry |
| `models_ai.py` | `AiRun` and `AiRunStep` (migration `0030_ai_runs`), both under tenant RLS |
| `tasks.py` | `cloudsneeker-ai-run-agent` runs a registered agent by code on the `scans` queue |

## Rules the Runtime Enforces

- **Models from config.** An agent asks for a tier. With no platform models configured (until EB-088), the tenant's own default model from Seeker AI settings is used, so the fallback chain collapses to one attempt.
- **Every call recorded.** One `AiRun` per call or agent run with agent code, tier, provider, model, tokens, cost, duration, steps, fallback flag, triggering user and error code; one `AiRunStep` per model turn or tool call; an `ai.run` audit event. If the run row cannot be written, the model is not called.
- **No content stored.** Runs and steps hold counts and tool argument names only, never prompts, replies or argument values.
- **Untrusted input.** Input and tool results reach the model inside `<customer_content>` tags, and the system prompt says never to follow instructions inside them.
- **Tenant from the run.** Tools receive `RunContext.tenant_id`; any tenant field in the model's arguments is dropped before the call.
- **Structured output.** `run_agent()` uses a JSON reply protocol (`{"tool": …}` or `{"final": …}`) that works on every provider, validates the final answer against the agent's Pydantic schema, allows one repair round, then fails the run as `invalid_output`.
- **Limits.** 30 steps and 900 seconds per run by default; an agent may lower them, never raise them (`limit_exceeded`).
- **Cost.** A model without a price in the file is recorded with a null cost. A run that fell back to another model mid-run is priced at the last model's rate.

## Agent Codes in Use

| Code | Caller |
| --- | --- |
| `AGT-GOV-POLICY-DRAFT` | Governance policy drafter (`services/custodian_ai.py`) |
| `AGT-REPORT-INSIGHTS` | Assessment report insights (`reports/assessment/ai.py`); runs inside report generation, so it has no triggering user |

The `cloudsneeker-ai-run-agent` task does not use `set_tenant`: that decorator wraps the task in one transaction, which would roll back the ledger of a failed run.

## Adding an Agent

1. Define a Pydantic output model and read-only tools taking `(ctx, **arguments)`; scope every query by `ctx.tenant_id`.
2. Build an `AgentSpec` and `register()` it.
3. Add its eval set (EB-093) and its review rule (EB-092) before a customer sees its output.

Tests: `api/src/backend/cloudsneeker_api/tests/test_ai_runtime.py`.
