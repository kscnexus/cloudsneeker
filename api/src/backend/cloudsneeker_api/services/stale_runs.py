"""Fail AppSec and Custodian runs that a dead worker left behind.

A worker killed mid-run (out of memory, a deploy, or a scan job hitting its
time limit) leaves the run ``running``. Schedules skip a target while it has an
active run, and the per-target and per-tenant limits count it, so one dead run
blocks that target for good. A ``pending`` run whose queue message was lost
never starts either. This sweep fails an AppSec run once its heartbeat stops,
a Custodian run once it outlives its dry-run timeout, and a pending run after
a day.
"""

from __future__ import annotations

import os
from datetime import UTC, datetime, timedelta

from cloudsneeker_api.appsec.engine import stale_after_seconds

MARGIN_SECONDS = 900
# Deferred runs are re-queued every 30 s while the tenant's slots are full, so
# a run still pending after a day lost its queue message.
PENDING_MAX_AGE = timedelta(hours=24)
STALE_RUNNING_ERROR = (
    "The scan worker stopped before this run finished (restart, memory limit "
    "or time limit). Run it again."
)
STALE_PENDING_ERROR = "This run was queued but never started. Run it again."
ERROR_CLASS = "timeout"


def claim_run(manager, run, **fields) -> bool:
    """Move a pending run to ``fields`` in one UPDATE; False if already taken.

    A queue message can be delivered twice (late ack after a worker restart);
    only the delivery whose UPDATE matches the pending row runs the scan.
    """
    claimed = manager.filter(
        tenant_id=run.tenant_id, id=run.id, status="pending"
    ).update(updated_at=datetime.now(UTC), **fields)
    if claimed:
        for name, value in fields.items():
            setattr(run, name, value)
    return bool(claimed)


def _managers():
    from api.db_router import MainRouter
    from cloudsneeker_api.models import CustodianRun, TrivyRun

    # Cross-tenant maintenance job: the admin connection bypasses RLS.
    return (
        TrivyRun.objects.using(MainRouter.admin_db),
        CustodianRun.objects.using(MainRouter.admin_db),
    )


def _fail(manager, *, status: str, cutoff_field: str, cutoff: datetime, now, error):
    # Filtering on status in the UPDATE keeps a run that finished in between.
    return manager.filter(status=status, **{cutoff_field: cutoff}).update(
        status="failed",
        finished_at=now,
        error=error,
        error_class=ERROR_CLASS,
        updated_at=now,
    )


def fail_stale_runs(now: datetime | None = None) -> dict[str, int]:
    """Fail stale runs in every tenant and return how many of each were failed."""
    now = now or datetime.now(UTC)
    trivy, custodian = _managers()
    custodian_longest = int(os.environ.get("C7N_DRYRUN_TIMEOUT", "900"))
    pending_cutoff = now - PENDING_MAX_AGE
    return {
        "trivy_running": _fail(
            trivy,
            status="running",
            # Running AppSec scans write a heartbeat (engine.make_check_in).
            cutoff_field="updated_at__lt",
            cutoff=now - timedelta(seconds=stale_after_seconds()),
            now=now,
            error=STALE_RUNNING_ERROR,
        ),
        "trivy_pending": _fail(
            trivy,
            status="pending",
            cutoff_field="inserted_at__lt",
            cutoff=pending_cutoff,
            now=now,
            error=STALE_PENDING_ERROR,
        ),
        "custodian_running": _fail(
            custodian,
            status="running",
            cutoff_field="started_at__lt",
            cutoff=now - timedelta(seconds=custodian_longest + MARGIN_SECONDS),
            now=now,
            error=STALE_RUNNING_ERROR,
        ),
        "custodian_pending": _fail(
            custodian,
            status="pending",
            cutoff_field="inserted_at__lt",
            cutoff=pending_cutoff,
            now=now,
            error=STALE_PENDING_ERROR,
        ),
    }
