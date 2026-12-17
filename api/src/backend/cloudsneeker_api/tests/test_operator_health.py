"""Operator platform health (``GET /api/v1/operator/health``, EB-085)."""

from __future__ import annotations

from datetime import timedelta

import pytest
from api.models import Provider, Scan, StateChoices
from cloudsneeker_api.models import (
    JSON_API_TYPE_PREFIX,
    PlatformOperator,
    TrivyRun,
    TrivyTarget,
)
from cloudsneeker_api.services import platform_health
from cloudsneeker_api.views_operator import (
    OPERATOR_ENABLED_ENV,
    IsPlatformOperator,
    OperatorHealthView,
)
from django.urls import reverse
from django.utils import timezone

ROLES = ("owner", "billing", "support", "read_only")


@pytest.fixture(autouse=True)
def _no_broker(monkeypatch):
    """Tests have no Celery broker; the two broker sections return fixed data."""
    monkeypatch.setitem(
        platform_health.SECTIONS,
        "workers",
        lambda now: {"online": 1, "workers": [{"name": "w@h", "active_tasks": 0}]},
    )
    monkeypatch.setitem(
        platform_health.SECTIONS, "queues", lambda now: {"total": 0, "queues": {}}
    )


@pytest.fixture
def make_operator(create_test_user):
    def _make(role: str = "owner", active: bool = True):
        operator, _ = PlatformOperator.objects.update_or_create(
            user=create_test_user, defaults={"role": role, "active": active}
        )
        return operator

    return _make


def _health(client):
    return client.get(reverse("operator-health"))


def _scan(provider, state, **fields):
    return Scan.objects.create(
        tenant_id=provider.tenant_id,
        provider=provider,
        name="scan",
        trigger=Scan.TriggerChoices.MANUAL,
        state=state,
        **fields,
    )


def _age(queryset, field: str, delta: timedelta):
    # ``auto_now`` fields ignore values given to ``create``.
    queryset.update(**{field: timezone.now() - delta})


# --- Access ---------------------------------------------------------------------


def test_health_view_uses_the_operator_permission():
    assert OperatorHealthView.permission_classes == [IsPlatformOperator]


@pytest.mark.django_db
class TestHealthAccess:
    def test_requires_authentication(self, client):
        assert _health(client).status_code == 401

    def test_tenant_admin_gets_404(self, authenticated_client):
        # A tenant role, even administrator, never reaches the console.
        response = _health(authenticated_client)
        assert response.status_code == 404
        assert "data" not in response.json()

    def test_inactive_operator_gets_404(self, authenticated_client, make_operator):
        make_operator("owner", active=False)
        assert _health(authenticated_client).status_code == 404

    def test_switch_turns_it_off(
        self, authenticated_client, make_operator, monkeypatch
    ):
        make_operator("owner")
        monkeypatch.setenv(OPERATOR_ENABLED_ENV, "false")
        assert _health(authenticated_client).status_code == 404

    @pytest.mark.parametrize("role", ROLES)
    def test_every_operator_role_reads(self, authenticated_client, make_operator, role):
        make_operator(role)
        response = _health(authenticated_client)
        assert response.status_code == 200
        assert response["Cache-Control"] == "no-store"
        data = response.json()["data"]
        assert data["type"] == f"{JSON_API_TYPE_PREFIX}platform-health"
        for section in platform_health.SECTIONS:
            assert section in data["attributes"], section

    def test_write_is_refused(self, authenticated_client, make_operator):
        make_operator("read_only")
        assert authenticated_client.post(reverse("operator-health")).status_code in (
            403,
            405,
        )


# --- Signals --------------------------------------------------------------------


@pytest.mark.django_db
class TestHealthSignals:
    def test_scans_are_read_across_tenants(
        self, authenticated_client, make_operator, tenants_fixture, provider_factory
    ):
        make_operator("support")
        # Tenant Three has no member: only an RLS bypass can see its scans.
        first = provider_factory(
            Provider.ProviderChoices.AWS.value, tenant=tenants_fixture[0]
        )
        third = provider_factory(
            Provider.ProviderChoices.AWS.value, tenant=tenants_fixture[2]
        )
        now = timezone.now()
        _scan(first, StateChoices.COMPLETED, completed_at=now, duration=60)
        _scan(third, StateChoices.COMPLETED, completed_at=now, duration=120)
        _scan(third, StateChoices.FAILED)
        stuck = _scan(third, StateChoices.AVAILABLE)
        _age(Scan.all_objects.filter(id=stuck.id), "inserted_at", timedelta(hours=1))
        running = _scan(third, StateChoices.EXECUTING, started_at=now)
        _age(Scan.all_objects.filter(id=running.id), "updated_at", timedelta(hours=3))
        # An application security run's Scan is counted with the runs, not here.
        _scan(
            third,
            StateChoices.FAILED,
            scanner_args={"source": "trivy_hub", "mode": "repo"},
        )
        # Scheduled for the future: not queued yet.
        _scan(first, StateChoices.SCHEDULED, scheduled_at=now + timedelta(hours=1))

        attributes = _health(authenticated_client).json()["data"]["attributes"]
        errors = {
            name: value["error"]
            for name, value in attributes.items()
            if isinstance(value, dict) and "error" in value
        }
        assert errors == {}
        scans = attributes["cloud_scans"]

        assert scans["completed_24h"] == 2
        assert scans["failed_24h"] == 1
        assert scans["failure_rate_24h"] == pytest.approx(1 / 3, abs=1e-3)
        assert scans["duration_24h"]["avg_seconds"] == 90
        assert scans["queued"] == 1
        assert scans["stuck_queued"] == 1
        assert scans["stuck_executing"] == 1
        stuck_ids = {row["id"]: row for row in scans["stuck"]}
        assert set(stuck_ids) == {str(stuck.id), str(running.id)}
        assert stuck_ids[str(stuck.id)]["tenant_name"] == "Tenant Three"

    def test_fresh_queued_scan_is_not_stuck(
        self, authenticated_client, make_operator, aws_provider
    ):
        make_operator("owner")
        _scan(aws_provider, StateChoices.AVAILABLE)
        scans = _health(authenticated_client).json()["data"]["attributes"][
            "cloud_scans"
        ]
        assert scans["queued"] == 1
        assert scans["stuck_queued"] == 0
        assert scans["stuck"] == []

    def test_appsec_runs(self, authenticated_client, make_operator, aws_provider):
        make_operator("owner")
        target = TrivyTarget.objects.create(
            tenant_id=aws_provider.tenant_id,
            name="repo",
            mode="repo",
            provider=aws_provider,
        )

        def run(status, **fields):
            return TrivyRun.objects.create(
                tenant_id=aws_provider.tenant_id,
                target=target,
                provider=aws_provider,
                status=status,
                **fields,
            )

        now = timezone.now()
        run(TrivyRun.Status.COMPLETED, finished_at=now, duration_ms=30000)
        run(TrivyRun.Status.FAILED, finished_at=now, error_class="rate_limited")
        pending = run(TrivyRun.Status.PENDING)
        _age(TrivyRun.objects.filter(id=pending.id), "inserted_at", timedelta(hours=1))

        runs = _health(authenticated_client).json()["data"]["attributes"]["appsec_runs"]

        assert runs["completed_24h"] == 1
        assert runs["failed_24h"] == 1
        assert runs["failures_by_class_24h"] == {"rate_limited": 1}
        assert runs["duration_24h"]["avg_seconds"] == 30
        assert runs["stuck_queued"] == 1
        assert runs["stuck"][0]["target"] == "repo"

    def test_tenants_and_database(
        self, authenticated_client, make_operator, tenants_fixture
    ):
        make_operator("owner")
        attributes = _health(authenticated_client).json()["data"]["attributes"]
        assert attributes["tenants"]["tenants"] >= 3
        assert attributes["tenants"]["tenants_new_7d"] >= 3
        assert attributes["tenants"]["users"] >= 1
        assert attributes["version"]["api_version"]
        database = attributes["database"]
        assert database["size_bytes"] > 0
        assert database["connections"] >= 1
        assert database["max_connections"] > 0

    def test_failing_section_does_not_fail_the_page(
        self, authenticated_client, make_operator, monkeypatch
    ):
        make_operator("owner")

        def broken(now):
            raise ConnectionError("broker down")

        monkeypatch.setitem(platform_health.SECTIONS, "queues", broken)
        response = _health(authenticated_client)
        assert response.status_code == 200
        attributes = response.json()["data"]["attributes"]
        assert attributes["queues"] == {"error": "ConnectionError"}
        assert "error" not in attributes["database"]


def test_duration_stats():
    assert platform_health._duration_stats([]) == {
        "count": 0,
        "avg_seconds": None,
        "p95_seconds": None,
    }
    stats = platform_health._duration_stats([float(n) for n in range(1, 101)])
    assert stats["count"] == 100
    assert stats["avg_seconds"] == 50.5
    assert stats["p95_seconds"] == 95.0
