"""Cross-tenant platform health for the operator console (EB-085).

Every query runs on ``MainRouter.admin_db``, which bypasses row-level
security on purpose: only ``OperatorHealthView`` (operator-only) calls this
module. Each section is computed on its own and a failing section reports
``{"error": ...}`` instead of failing the whole page, so a broker outage still
shows database and scan health.
"""

from __future__ import annotations

import logging
import os
import time
from datetime import datetime, timedelta

logger = logging.getLogger(__name__)

# A queued run that has not started after this long is reported as stuck.
QUEUED_STUCK_AFTER = timedelta(minutes=30)
# A running cloud scan whose row has not changed for this long is stuck
# (progress updates touch ``updated_at``).
EXECUTING_STUCK_AFTER = timedelta(hours=2)
WINDOW = timedelta(hours=24)
# Finished-in-24-hours queries only look at rows created this recently, so
# they stay on recent rows of large tables.
RECENT_ROWS = timedelta(days=7)
# Application security runs also write a ``Scan``; they are counted as runs.
APP_SECURITY_SCAN_SOURCE = "trivy_hub"
STUCK_LIST_LIMIT = 25
FAILED_TASKS_LIMIT = 10
WORKER_TIMEOUT_SECONDS = 1.5
# Queues the worker consumes (``docker-entrypoint.sh``).
CELERY_QUEUES = (
    "celery",
    "scans",
    "scan-reports",
    "deletion",
    "backfill",
    "overview",
    "integrations",
    "compliance",
    "attack-paths-scans",
)


def _admin_db() -> str:
    from api.db_router import MainRouter

    return MainRouter.admin_db


def _iso(value):
    return value.isoformat() if value else None


def _duration_stats(seconds: list[float]) -> dict:
    if not seconds:
        return {"count": 0, "avg_seconds": None, "p95_seconds": None}
    ordered = sorted(seconds)
    p95 = ordered[min(len(ordered) - 1, int(round(0.95 * (len(ordered) - 1))))]
    return {
        "count": len(ordered),
        "avg_seconds": round(sum(ordered) / len(ordered), 1),
        "p95_seconds": round(p95, 1),
    }


def _tenant_names(tenant_ids) -> dict[str, str]:
    from api.models import Tenant

    return {
        str(row["id"]): row["name"]
        for row in Tenant.objects.using(_admin_db())
        .filter(id__in=list(tenant_ids))
        .values("id", "name")
    }


# --- Scans and runs ----------------------------------------------------------------


def cloud_scans(now: datetime) -> dict:
    """Provider scans: queue, running, stuck, failures and run time (24 hours)."""
    from api.models import Scan, StateChoices
    from django.db.models import Count, F, Q
    from django.db.models.functions import Coalesce

    scans = Scan.all_objects.using(_admin_db()).filter(
        Q(scanner_args__source__isnull=True)
        | ~Q(scanner_args__source=APP_SECURITY_SCAN_SOURCE)
    )
    queued_states = [StateChoices.AVAILABLE, StateChoices.SCHEDULED]
    # A scheduled scan waits for ``scheduled_at``; only a past-due one is queued.
    due = scans.annotate(due_at=Coalesce(F("scheduled_at"), F("inserted_at"))).filter(
        state__in=queued_states, due_at__lte=now
    )
    stuck_queued = due.filter(due_at__lte=now - QUEUED_STUCK_AFTER)
    stuck_executing = scans.filter(
        state=StateChoices.EXECUTING, updated_at__lte=now - EXECUTING_STUCK_AFTER
    )
    recent = scans.filter(inserted_at__gte=now - RECENT_ROWS).filter(
        Q(completed_at__gte=now - WINDOW)
        | Q(state=StateChoices.FAILED, updated_at__gte=now - WINDOW)
    )
    by_state = {
        row["state"]: row["total"]
        for row in recent.values("state").annotate(total=Count("id")).order_by()
    }
    durations = [
        float(value)
        for value in recent.filter(
            state=StateChoices.COMPLETED, duration__isnull=False
        ).values_list("duration", flat=True)
    ]
    stuck = _cloud_stuck_rows(stuck_queued, stuck_executing)
    completed = by_state.get(StateChoices.COMPLETED, 0)
    failed = by_state.get(StateChoices.FAILED, 0)
    return {
        "queued": due.count(),
        "executing": scans.filter(state=StateChoices.EXECUTING).count(),
        "stuck_queued": stuck_queued.count(),
        "stuck_executing": stuck_executing.count(),
        "completed_24h": completed,
        "failed_24h": failed,
        "failure_rate_24h": _rate(failed, completed + failed),
        "duration_24h": _duration_stats(durations),
        "stuck": stuck,
    }


def _cloud_stuck_rows(stuck_queued, stuck_executing) -> list[dict]:
    fields = ("id", "tenant_id", "state", "name", "provider__alias", "provider__uid")
    rows = [
        dict(row, since=row["due_at"])
        for row in stuck_queued.values(*fields, "due_at")[:STUCK_LIST_LIMIT]
    ] + [
        dict(row, since=row["updated_at"])
        for row in stuck_executing.values(*fields, "updated_at")[:STUCK_LIST_LIMIT]
    ]
    rows.sort(key=lambda row: row["since"])
    return [
        {
            "kind": "cloud_scan",
            "id": str(row["id"]),
            "tenant_id": str(row["tenant_id"]),
            "state": str(row["state"]),
            "name": row["name"] or "",
            "target": row["provider__alias"] or row["provider__uid"] or "",
            "since": _iso(row["since"]),
        }
        for row in rows[:STUCK_LIST_LIMIT]
    ]


def appsec_runs(now: datetime) -> dict:
    """Application security runs: the same signals, plus failures by class."""
    from cloudsneeker_api.appsec.engine import stale_after_seconds
    from cloudsneeker_api.models import TrivyRun
    from django.db.models import Count

    runs = TrivyRun.objects.using(_admin_db())
    status = TrivyRun.Status
    stuck_queued = runs.filter(
        status=status.PENDING, inserted_at__lte=now - QUEUED_STUCK_AFTER
    )
    stuck_running = runs.filter(
        status=status.RUNNING,
        updated_at__lte=now - timedelta(seconds=stale_after_seconds()),
    )
    recent = runs.filter(
        inserted_at__gte=now - RECENT_ROWS, finished_at__gte=now - WINDOW
    )
    by_status = {
        row["status"]: row["total"]
        for row in recent.values("status").annotate(total=Count("id")).order_by()
    }
    failures_by_class = {
        (row["error_class"] or "unknown"): row["total"]
        for row in recent.filter(status=status.FAILED)
        .values("error_class")
        .annotate(total=Count("id"))
        .order_by("-total")
    }
    durations = [
        value / 1000
        for value in recent.filter(
            status=status.COMPLETED, duration_ms__isnull=False
        ).values_list("duration_ms", flat=True)
    ]
    fields = ("id", "tenant_id", "status", "target__name", "branch")
    rows = [
        dict(row, since=row["inserted_at"])
        for row in stuck_queued.values(*fields, "inserted_at")[:STUCK_LIST_LIMIT]
    ] + [
        dict(row, since=row["updated_at"])
        for row in stuck_running.values(*fields, "updated_at")[:STUCK_LIST_LIMIT]
    ]
    rows.sort(key=lambda row: row["since"])
    completed = by_status.get(status.COMPLETED, 0)
    failed = by_status.get(status.FAILED, 0)
    return {
        "queued": runs.filter(status=status.PENDING).count(),
        "executing": runs.filter(status=status.RUNNING).count(),
        "stuck_queued": stuck_queued.count(),
        "stuck_executing": stuck_running.count(),
        "completed_24h": completed,
        "failed_24h": failed,
        "failure_rate_24h": _rate(failed, completed + failed),
        "failures_by_class_24h": failures_by_class,
        "duration_24h": _duration_stats(durations),
        "stuck": [
            {
                "kind": "appsec_run",
                "id": str(row["id"]),
                "tenant_id": str(row["tenant_id"]),
                "state": row["status"],
                "name": row["branch"] or "",
                "target": row["target__name"] or "",
                "since": _iso(row["since"]),
            }
            for row in rows[:STUCK_LIST_LIMIT]
        ],
    }


def _rate(part: int, whole: int):
    return round(part / whole, 4) if whole else None


# --- Tenants and users --------------------------------------------------------------


def tenants(now: datetime) -> dict:
    """Tenant and user counts, sign-ups and sign-ins over 7 and 30 days."""
    from api.models import Tenant, User

    alias = _admin_db()
    tenant_rows = Tenant.objects.using(alias)
    users = User.objects.using(alias)
    week, month = now - timedelta(days=7), now - timedelta(days=30)
    return {
        "tenants": tenant_rows.count(),
        "tenants_new_7d": tenant_rows.filter(inserted_at__gte=week).count(),
        "tenants_new_30d": tenant_rows.filter(inserted_at__gte=month).count(),
        "users": users.count(),
        "users_new_7d": users.filter(date_joined__gte=week).count(),
        "users_new_30d": users.filter(date_joined__gte=month).count(),
        "users_signed_in_7d": users.filter(last_login__gte=week).count(),
    }


# --- Celery -------------------------------------------------------------------------


def workers() -> dict:
    """Workers that answer within a second and a half, with their active tasks."""
    from config.celery import celery_app

    replies = celery_app.control.inspect(timeout=WORKER_TIMEOUT_SECONDS).active() or {}
    return {
        "online": len(replies),
        "workers": [
            {"name": name, "active_tasks": len(tasks or [])}
            for name, tasks in sorted(replies.items())
        ],
    }


def queues() -> dict:
    """Messages waiting per broker queue."""
    from config.celery import celery_app

    depth = {}
    with celery_app.connection_for_read() as connection:
        # A broker outage fails the section instead of retrying for minutes.
        connection.ensure_connection(max_retries=1)
        channel = connection.default_channel
        for name in CELERY_QUEUES:
            try:
                depth[name] = channel.queue_declare(
                    queue=name, passive=True
                ).message_count
            except connection.channel_errors:
                # The broker drops an empty queue's key: passive declare fails.
                depth[name] = 0
    return {"total": sum(depth.values()), "queues": depth}


def failed_tasks(now: datetime) -> dict:
    """Celery task failures in the last 24 hours, by task name."""
    from django.db.models import Count
    from django_celery_results.models import TaskResult

    failures = TaskResult.objects.using(_admin_db()).filter(
        status="FAILURE", date_done__gte=now - WINDOW
    )
    return {
        "total": failures.count(),
        "by_task": [
            {"task_name": row["task_name"] or "unknown", "count": row["total"]}
            for row in failures.values("task_name")
            .annotate(total=Count("id"))
            .order_by("-total")[:FAILED_TASKS_LIMIT]
        ],
    }


# --- Database -----------------------------------------------------------------------


def database() -> dict:
    """Size, connections by state and round-trip time of the database."""
    from django.db import connections

    connection = connections[_admin_db()]
    started = time.monotonic()
    with connection.cursor() as cursor:
        cursor.execute("SELECT 1")
        cursor.fetchone()
        latency_ms = round((time.monotonic() - started) * 1000, 1)
        cursor.execute("SELECT pg_database_size(current_database())")
        size_bytes = cursor.fetchone()[0]
        cursor.execute(
            "SELECT coalesce(state, 'unknown'), count(*) FROM pg_stat_activity "
            "WHERE datname = current_database() GROUP BY 1"
        )
        by_state = dict(cursor.fetchall())
        cursor.execute("SHOW max_connections")
        max_connections = int(cursor.fetchone()[0])
    total = sum(by_state.values())
    return {
        "latency_ms": latency_ms,
        "size_bytes": size_bytes,
        "connections": total,
        "connections_by_state": by_state,
        "max_connections": max_connections,
        "connection_usage": _rate(total, max_connections),
    }


# --- Integrations -------------------------------------------------------------------


def integrations() -> dict:
    """Configured integrations per type and their last connection result."""
    from api.models import Integration
    from cloudsneeker_api.models import EmailDeliveryConfig, SlackAppConfig
    from django.db.models import Count, Q

    alias = _admin_db()
    rows = (
        Integration.objects.using(alias)
        .values("integration_type")
        .annotate(
            total=Count("id"),
            enabled=Count("id", filter=Q(enabled=True)),
            connected=Count("id", filter=Q(connected=True)),
            disconnected=Count("id", filter=Q(connected=False)),
        )
        .order_by()
    )
    by_type = {
        str(row["integration_type"]): {
            "total": row["total"],
            "enabled": row["enabled"],
            "connected": row["connected"],
            "disconnected": row["disconnected"],
        }
        for row in rows
    }
    for label, model in (("email", EmailDeliveryConfig), ("slack_app", SlackAppConfig)):
        configs = model.objects.using(alias)
        by_type[label] = {
            "total": configs.count(),
            "enabled": configs.filter(enabled=True).count(),
            "connected": None,
            "disconnected": None,
        }
    return {"by_type": by_type}


# --- Version ------------------------------------------------------------------------


def version() -> dict:
    """API version and the release tag the deploy set, if any."""
    from config.version import RELEASE_ID

    return {
        "api_version": RELEASE_ID,
        "release": os.environ.get("CLOUDSNEEKER_RELEASE_VERSION", ""),
    }


# --- Page ---------------------------------------------------------------------------

SECTIONS = {
    "version": lambda now: version(),
    "cloud_scans": lambda now: cloud_scans(now),
    "appsec_runs": lambda now: appsec_runs(now),
    "tenants": lambda now: tenants(now),
    "workers": lambda now: workers(),
    "queues": lambda now: queues(),
    "failed_tasks": lambda now: failed_tasks(now),
    "database": lambda now: database(),
    "integrations": lambda now: integrations(),
}


def snapshot(now: datetime | None = None) -> dict:
    """Every section; one that raises becomes ``{"error": "<exception class>"}``."""
    from django.utils import timezone

    now = now or timezone.now()
    result: dict = {"generated_at": now.isoformat()}
    for name, compute in SECTIONS.items():
        try:
            result[name] = compute(now)
        except Exception as error:
            logger.exception("Platform health section failed section=%s", name)
            result[name] = {"error": type(error).__name__}
    stuck = result["cloud_scans"].get("stuck", []) + result["appsec_runs"].get(
        "stuck", []
    )
    names = _safe_tenant_names({row["tenant_id"] for row in stuck})
    for row in stuck:
        row["tenant_name"] = names.get(row["tenant_id"], "")
    return result


def _safe_tenant_names(tenant_ids) -> dict[str, str]:
    if not tenant_ids:
        return {}
    try:
        return _tenant_names(tenant_ids)
    except Exception:
        logger.exception("Tenant names for stuck runs not loaded")
        return {}
