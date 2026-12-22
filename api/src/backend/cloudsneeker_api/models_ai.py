"""AI run ledger (EB-089): one row per model call or agent run, steps below it.

Written only by ``cloudsneeker_api.ai.runtime``. Rows hold token counts,
cost and redacted summaries, never prompts or replies, so the ledger can be
shown to operators (EB-094) without exposing customer content.
"""

from uuid import uuid4

from api.rls import RowLevelSecurityConstraint
from cloudsneeker_api.models import TABLE_PREFIX, CloudsneekerRLSModel
from django.db import models


class AiRun(CloudsneekerRLSModel):
    """One model call or agent run for a tenant."""

    class Status(models.TextChoices):
        RUNNING = "running", "Running"
        SUCCEEDED = "succeeded", "Succeeded"
        FAILED = "failed", "Failed"

    id = models.UUIDField(primary_key=True, default=uuid4, editable=False)
    inserted_at = models.DateTimeField(auto_now_add=True, editable=False)
    finished_at = models.DateTimeField(null=True, blank=True)
    agent_code = models.CharField(max_length=64)
    tier = models.CharField(max_length=16, blank=True, default="")
    provider_type = models.CharField(max_length=32, blank=True, default="")
    model = models.CharField(max_length=255, blank=True, default="")
    status = models.CharField(
        max_length=16, choices=Status.choices, default=Status.RUNNING
    )
    tokens_in = models.PositiveIntegerField(default=0)
    tokens_out = models.PositiveIntegerField(default=0)
    # Null when the model has no price in ``ai_models.yaml``.
    cost_usd = models.DecimalField(
        max_digits=12, decimal_places=6, null=True, blank=True
    )
    duration_ms = models.PositiveIntegerField(default=0)
    steps = models.PositiveSmallIntegerField(default=0)
    fallback_used = models.BooleanField(default=False)
    triggered_by = models.UUIDField(null=True, blank=True)
    error_code = models.CharField(max_length=64, blank=True, default="")
    error = models.CharField(max_length=500, blank=True, default="")

    class Meta(CloudsneekerRLSModel.Meta):
        db_table = f"{TABLE_PREFIX}ai_runs"
        indexes = [
            models.Index(
                fields=["tenant_id", "inserted_at"], name="cs_ai_run_tenant_time"
            ),
            models.Index(fields=["agent_code", "inserted_at"], name="cs_ai_run_agent"),
        ]
        constraints = [
            RowLevelSecurityConstraint(
                field="tenant_id",
                name="rls_on_%(class)s",
                statements=["SELECT", "INSERT", "UPDATE", "DELETE"],
            ),
        ]


class AiRunStep(CloudsneekerRLSModel):
    """One model turn or tool call inside a run; arguments are redacted."""

    class Kind(models.TextChoices):
        MODEL_TURN = "model_turn", "Model turn"
        TOOL_CALL = "tool_call", "Tool call"

    id = models.UUIDField(primary_key=True, default=uuid4, editable=False)
    inserted_at = models.DateTimeField(auto_now_add=True, editable=False)
    run = models.ForeignKey(AiRun, on_delete=models.CASCADE, related_name="run_steps")
    seq = models.PositiveSmallIntegerField()
    kind = models.CharField(max_length=16, choices=Kind.choices)
    tool_name = models.CharField(max_length=100, blank=True, default="")
    summary = models.CharField(max_length=500, blank=True, default="")
    tokens_in = models.PositiveIntegerField(default=0)
    tokens_out = models.PositiveIntegerField(default=0)

    class Meta(CloudsneekerRLSModel.Meta):
        db_table = f"{TABLE_PREFIX}ai_run_steps"
        constraints = [
            RowLevelSecurityConstraint(
                field="tenant_id",
                name="rls_on_%(class)s",
                statements=["SELECT", "INSERT", "UPDATE", "DELETE"],
            ),
        ]
