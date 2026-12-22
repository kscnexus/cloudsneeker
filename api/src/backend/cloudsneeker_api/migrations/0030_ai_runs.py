# AI run ledger (EB-089): one row per model call or agent run, with its steps.

import uuid

import api.rls
import django.db.models.deletion
from django.db import migrations, models


class Migration(migrations.Migration):
    dependencies = [
        ("api", "0100_attack_paths_tmp_db_reap_periodic_task"),
        ("cloudsneeker_api", "0029_appsecfinding_branch"),
    ]

    operations = [
        migrations.CreateModel(
            name="AiRun",
            fields=[
                (
                    "id",
                    models.UUIDField(
                        default=uuid.uuid4,
                        editable=False,
                        primary_key=True,
                        serialize=False,
                    ),
                ),
                ("inserted_at", models.DateTimeField(auto_now_add=True)),
                ("finished_at", models.DateTimeField(blank=True, null=True)),
                ("agent_code", models.CharField(max_length=64)),
                ("tier", models.CharField(blank=True, default="", max_length=16)),
                (
                    "provider_type",
                    models.CharField(blank=True, default="", max_length=32),
                ),
                ("model", models.CharField(blank=True, default="", max_length=255)),
                (
                    "status",
                    models.CharField(
                        choices=[
                            ("running", "Running"),
                            ("succeeded", "Succeeded"),
                            ("failed", "Failed"),
                        ],
                        default="running",
                        max_length=16,
                    ),
                ),
                ("tokens_in", models.PositiveIntegerField(default=0)),
                ("tokens_out", models.PositiveIntegerField(default=0)),
                (
                    "cost_usd",
                    models.DecimalField(
                        blank=True, decimal_places=6, max_digits=12, null=True
                    ),
                ),
                ("duration_ms", models.PositiveIntegerField(default=0)),
                ("steps", models.PositiveSmallIntegerField(default=0)),
                ("fallback_used", models.BooleanField(default=False)),
                ("triggered_by", models.UUIDField(blank=True, null=True)),
                ("error_code", models.CharField(blank=True, default="", max_length=64)),
                ("error", models.CharField(blank=True, default="", max_length=500)),
                (
                    "tenant",
                    models.ForeignKey(
                        on_delete=django.db.models.deletion.CASCADE, to="api.tenant"
                    ),
                ),
            ],
            options={
                "db_table": "cloudsneeker_ai_runs",
                "abstract": False,
            },
        ),
        migrations.CreateModel(
            name="AiRunStep",
            fields=[
                (
                    "id",
                    models.UUIDField(
                        default=uuid.uuid4,
                        editable=False,
                        primary_key=True,
                        serialize=False,
                    ),
                ),
                ("inserted_at", models.DateTimeField(auto_now_add=True)),
                ("seq", models.PositiveSmallIntegerField()),
                (
                    "kind",
                    models.CharField(
                        choices=[
                            ("model_turn", "Model turn"),
                            ("tool_call", "Tool call"),
                        ],
                        max_length=16,
                    ),
                ),
                ("tool_name", models.CharField(blank=True, default="", max_length=100)),
                ("summary", models.CharField(blank=True, default="", max_length=500)),
                ("tokens_in", models.PositiveIntegerField(default=0)),
                ("tokens_out", models.PositiveIntegerField(default=0)),
                (
                    "run",
                    models.ForeignKey(
                        on_delete=django.db.models.deletion.CASCADE,
                        related_name="run_steps",
                        to="cloudsneeker_api.airun",
                    ),
                ),
                (
                    "tenant",
                    models.ForeignKey(
                        on_delete=django.db.models.deletion.CASCADE, to="api.tenant"
                    ),
                ),
            ],
            options={
                "db_table": "cloudsneeker_ai_run_steps",
                "abstract": False,
            },
        ),
        migrations.AddIndex(
            model_name="airun",
            index=models.Index(
                fields=["tenant_id", "inserted_at"], name="cs_ai_run_tenant_time"
            ),
        ),
        migrations.AddIndex(
            model_name="airun",
            index=models.Index(
                fields=["agent_code", "inserted_at"], name="cs_ai_run_agent"
            ),
        ),
        migrations.AddConstraint(
            model_name="airun",
            constraint=api.rls.RowLevelSecurityConstraint(
                "tenant_id",
                name="rls_on_airun",
                statements=["SELECT", "INSERT", "UPDATE", "DELETE"],
            ),
        ),
        migrations.AddConstraint(
            model_name="airunstep",
            constraint=api.rls.RowLevelSecurityConstraint(
                "tenant_id",
                name="rls_on_airunstep",
                statements=["SELECT", "INSERT", "UPDATE", "DELETE"],
            ),
        ),
    ]
