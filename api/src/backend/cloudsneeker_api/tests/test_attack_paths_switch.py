"""Attack Paths can be switched off so a deployment can run without Neo4j."""

import pytest
from tasks.jobs.attack_paths.config import is_provider_available


class TestAttackPathsSwitch:
    def test_enabled_by_default(self, monkeypatch):
        monkeypatch.delenv("CLOUDSNEEKER_ATTACK_PATHS_ENABLED", raising=False)

        assert is_provider_available("aws") is True

    @pytest.mark.parametrize("value", ["false", "0", "off", "no", " FALSE "])
    def test_switched_off(self, monkeypatch, value):
        monkeypatch.setenv("CLOUDSNEEKER_ATTACK_PATHS_ENABLED", value)

        assert is_provider_available("aws") is False

    def test_unknown_provider_stays_unavailable(self, monkeypatch):
        monkeypatch.setenv("CLOUDSNEEKER_ATTACK_PATHS_ENABLED", "true")

        assert is_provider_available("not-a-provider") is False


@pytest.mark.parametrize(
    "task_name",
    [
        "cleanup_stale_attack_paths_scans_task",
        "reap_orphaned_attack_paths_tmp_databases_task",
    ],
)
def test_delayed_cleanup_skips_disabled_graph(monkeypatch, task_name):
    from tasks import tasks

    monkeypatch.setenv("CLOUDSNEEKER_ATTACK_PATHS_ENABLED", "false")
    for name in ("cleanup_stale_attack_paths_scans", "reap_orphaned_tmp_databases"):
        monkeypatch.setattr(tasks, name, lambda: pytest.fail("Unexpected graph access"))
    assert getattr(tasks, task_name).run() == {"skipped": "disabled"}


def test_disabled_health_keeps_mandatory_dependencies(monkeypatch):
    from unittest.mock import patch

    from api import health

    monkeypatch.setenv("CLOUDSNEEKER_ATTACK_PATHS_ENABLED", "false")
    monkeypatch.setattr(health, "_readiness_cache", None)
    with (
        patch.object(health, "_probe_graph_db") as graph,
        patch.object(health, "_probe_postgres") as postgres,
        patch.object(health, "_probe_valkey") as valkey,
    ):
        payload, code = health._readiness_payload()
        assert code == 200
        assert payload["graphdb"] == {"enabled": False}
        assert "graphdb:responseTime" not in payload["checks"]
        postgres.assert_called_once()
        valkey.assert_called_once()
        graph.assert_not_called()

        health._readiness_cache = None
        valkey.side_effect = RuntimeError("offline")
        assert health._readiness_payload()[1] == 503
        graph.assert_not_called()


def test_disabled_provider_deletion_preserves_provider_and_schedule(monkeypatch):
    from unittest.mock import Mock, patch

    from api.exceptions import ConflictException
    from api.v1 import views

    monkeypatch.setenv("CLOUDSNEEKER_ATTACK_PATHS_ENABLED", "off")
    view = Mock()
    provider = view.get_object.return_value
    provider.is_deleted = False
    with (
        patch.object(views, "PeriodicTask") as schedules,
        patch.object(views, "delete_provider_task") as job,
        pytest.raises(ConflictException) as error,
    ):
        views.ProviderViewSet.destroy(view, Mock(), pk="dummy")
    assert error.value.status_code == 409
    assert provider.is_deleted is False
    provider.save.assert_not_called()
    schedules.objects.filter.assert_not_called()
    job.delay.assert_not_called()


def test_disabled_tenant_deletion_checks_owner_before_refusal(monkeypatch):
    from unittest.mock import Mock, patch

    from api.exceptions import ConflictException
    from api.v1 import views

    monkeypatch.setenv("CLOUDSNEEKER_ATTACK_PATHS_ENABLED", "false")
    with (
        patch.object(views, "Membership") as memberships,
        patch.object(views, "transaction") as transaction,
        patch.object(views, "delete_tenant_task") as job,
    ):
        current = memberships.objects.filter.return_value.first
        current.return_value = None
        with pytest.raises(views.PermissionDenied):
            views.TenantViewSet.destroy(Mock(), Mock())
        current.return_value = Mock(role=memberships.RoleChoices.OWNER)
        with pytest.raises(ConflictException) as error:
            views.TenantViewSet.destroy(Mock(), Mock())
        assert error.value.status_code == 409
        transaction.atomic.assert_not_called()
        job.apply_async.assert_not_called()


def test_queued_deletions_refuse_before_touching_dependencies(monkeypatch):
    from unittest.mock import patch

    from cloudsneeker_api.attack_paths import GraphCleanupUnavailable
    from tasks.jobs import deletion

    monkeypatch.setenv("CLOUDSNEEKER_ATTACK_PATHS_ENABLED", "false")
    with (
        patch.object(deletion, "rls_transaction") as database,
        patch.object(deletion, "Provider") as provider,
        patch.object(deletion, "graph_database") as graph,
        patch.object(deletion, "Tenant") as tenant,
    ):
        with pytest.raises(GraphCleanupUnavailable):
            deletion.delete_provider("tenant", "provider")
        with pytest.raises(GraphCleanupUnavailable):
            deletion.delete_tenant("tenant")
        database.assert_not_called()
        assert not provider.mock_calls
        assert not graph.mock_calls
        assert not tenant.mock_calls
