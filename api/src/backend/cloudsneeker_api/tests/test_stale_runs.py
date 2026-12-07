"""Unit tests for failing AppSec and Custodian runs left behind by a dead worker."""

from datetime import UTC, datetime, timedelta
from unittest.mock import MagicMock, patch

from cloudsneeker_api.services import stale_runs

MODULE = "cloudsneeker_api.services.stale_runs"
NOW = datetime(2026, 12, 7, 12, 0, tzinfo=UTC)


def _sweep(trivy_counts=(0, 0), custodian_counts=(0, 0), env=None):
    trivy = MagicMock()
    trivy.filter.return_value.update.side_effect = list(trivy_counts)
    custodian = MagicMock()
    custodian.filter.return_value.update.side_effect = list(custodian_counts)
    with (
        patch(f"{MODULE}._managers", return_value=(trivy, custodian)),
        patch(f"{MODULE}.longest_run_seconds", return_value=3600),
        patch.dict("os.environ", env or {}, clear=False),
    ):
        result = stale_runs.fail_stale_runs(now=NOW)
    return result, trivy, custodian


def _filters(manager):
    return [call.kwargs for call in manager.filter.call_args_list]


class TestFailStaleRuns:
    def test_counts_every_failed_run(self):
        result, _, _ = _sweep(trivy_counts=(2, 1), custodian_counts=(3, 0))

        assert result == {
            "trivy_running": 2,
            "trivy_pending": 1,
            "custodian_running": 3,
            "custodian_pending": 0,
        }

    def test_trivy_running_cutoff_is_the_longest_a_scan_may_take(self):
        _, trivy, _ = _sweep()

        running, pending = _filters(trivy)
        assert running == {
            "status": "running",
            "started_at__lt": NOW - timedelta(seconds=3600),
        }
        assert pending == {
            "status": "pending",
            "inserted_at__lt": NOW - stale_runs.PENDING_MAX_AGE,
        }

    def test_custodian_running_cutoff_follows_the_dry_run_timeout(self):
        _, _, custodian = _sweep(env={"C7N_DRYRUN_TIMEOUT": "1000"})

        running, _ = _filters(custodian)
        assert running["started_at__lt"] == NOW - timedelta(
            seconds=1000 + stale_runs.MARGIN_SECONDS
        )

    def test_runs_are_failed_with_a_timeout_and_a_reason(self):
        _, trivy, custodian = _sweep()

        for manager in (trivy, custodian):
            fields = manager.filter.return_value.update.call_args.kwargs
            assert fields["status"] == "failed"
            assert fields["error_class"] == "timeout"
            assert fields["finished_at"] == NOW
            assert fields["error"]

    def test_update_only_touches_rows_still_in_the_stale_status(self):
        """A run that finished between read and write must keep its result."""
        _, trivy, _ = _sweep()

        statuses = [kwargs["status"] for kwargs in _filters(trivy)]
        assert statuses == ["running", "pending"]


class TestClaimRun:
    def _run(self):
        run = MagicMock()
        run.tenant_id = "t-1"
        run.id = "r-1"
        run.status = "pending"
        return run

    def test_claims_a_pending_run_and_mirrors_the_fields(self):
        manager = MagicMock()
        manager.filter.return_value.update.return_value = 1
        run = self._run()

        claimed = stale_runs.claim_run(manager, run, status="running", error="")

        assert claimed is True
        manager.filter.assert_called_once_with(
            tenant_id="t-1", id="r-1", status="pending"
        )
        assert manager.filter.return_value.update.call_args.kwargs["status"] == (
            "running"
        )
        assert run.status == "running"

    def test_second_delivery_does_not_claim_the_run(self):
        manager = MagicMock()
        manager.filter.return_value.update.return_value = 0
        run = self._run()

        claimed = stale_runs.claim_run(manager, run, status="running")

        assert claimed is False
        assert run.status == "pending"
