"""Global search: groups per product area, visibility and query rules."""

from __future__ import annotations

import pytest
from api.models import Finding, Resource, ResourceFindingMapping, Scan, StateChoices
from cloudsneeker_api.models import (
    AlertRule,
    AppSecApplication,
    CustodianPolicy,
    CustodianRun,
)
from cloudsneeker_api.services.area_findings import (
    _remediation,
    metadata_value,
    search_words,
)
from cloudsneeker_api.services.global_search import (
    GlobalSearchError,
    clean_query,
)
from django.urls import reverse
from django.utils import timezone

POLICY_YAML = """
policies:
  - name: public-bucket
    resource: aws.s3
    metadata:
      severity: high
"""


class TestCleanQuery:
    def test_collapses_whitespace_and_bounds_length(self):
        assert clean_query("  prod   bucket ") == "prod bucket"
        assert len(clean_query("x" * 500)) == 200

    @pytest.mark.parametrize("raw", [None, "", " ", "a"])
    def test_rejects_short_queries(self, raw):
        with pytest.raises(GlobalSearchError):
            clean_query(raw)


class TestSearchWords:
    def test_splits_lowers_and_dedupes(self):
        assert search_words("S3  Public s3") == ["s3", "public"]

    def test_caps_the_number_of_words(self):
        assert len(search_words(" ".join(f"w{i}" for i in range(20)))) == 8


class TestMetadataValue:
    def test_reads_prowler_lower_case_and_import_pascal_case_keys(self):
        assert metadata_value({"checktitle": "scan"}, "CheckTitle") == "scan"
        assert metadata_value({"CheckTitle": "import"}, "CheckTitle") == "import"
        assert metadata_value({}, "CheckTitle") is None

    def test_remediation_from_lower_case_metadata(self):
        metadata = {"remediation": {"recommendation": {"text": "Block access"}}}
        assert _remediation(metadata) == "Block access"


def _cloud_finding(
    provider, uid, check_id, scan=None, metadata=None, resource_name=None
):
    now = timezone.now()
    scan = scan or Scan.objects.create(
        tenant_id=provider.tenant_id,
        provider=provider,
        name="scan",
        trigger=Scan.TriggerChoices.MANUAL,
        state=StateChoices.COMPLETED,
        started_at=now,
        completed_at=now,
        scanner_args={},
    )
    finding = Finding.objects.create(
        tenant_id=provider.tenant_id,
        uid=uid,
        scan=scan,
        delta=None,
        status="FAIL",
        status_extended="detail",
        severity="high",
        impact="high",
        raw_result={},
        check_id=check_id,
        check_metadata=metadata or {"CheckTitle": "Bucket is public"},
        muted=False,
        first_seen_at=now,
    )
    if resource_name:
        resource = Resource.objects.create(
            tenant_id=provider.tenant_id,
            provider=provider,
            uid=f"arn:aws:s3:::{resource_name}",
            name=resource_name,
            region="eu-west-1",
            service="s3",
            type="bucket",
        )
        ResourceFindingMapping.objects.create(
            tenant_id=provider.tenant_id, resource=resource, finding=finding
        )
    return finding


def _policy(provider, name):
    policy = CustodianPolicy.objects.create(
        tenant_id=provider.tenant_id,
        name=name,
        policy_yaml=POLICY_YAML,
        provider=provider,
    )
    CustodianRun.objects.create(
        tenant_id=provider.tenant_id,
        policy=policy,
        provider=provider,
        status=CustodianRun.Status.COMPLETED,
        mode=CustodianRun.Mode.DRYRUN,
        finished_at=timezone.now(),
        output={
            "resources": [{"Name": "payroll-bucket", "c7n:policy": "public-bucket"}]
        },
    )
    return policy


def _groups(response) -> dict[str, dict]:
    assert response.status_code == 200, response.content
    return {item["id"]: item["attributes"] for item in response.json()["data"]}


@pytest.mark.django_db
class TestGlobalSearchApi:
    def test_application_search_matches_global_description(
        self, authenticated_client, aws_provider
    ):
        scope = {"tenant_id": aws_provider.tenant_id}
        expected = {
            str(AppSecApplication.objects.create(**scope, **fields).id)
            for fields in (
                {"name": "Ledger", "description": "Monthly RECONCILIATION"},
                {"name": "Reconciliation service"},
                {"name": "Payments", "owner": "Reconciliation team"},
            )
        }
        AppSecApplication.objects.create(**scope, name="Unrelated")

        query = {"filter[search]": "reconciliation"}
        groups = _groups(authenticated_client.get(reverse("global-search-list"), query))
        hits = groups["applications"]["hits"]
        assert {hit["id"] for hit in hits} == expected

        response = authenticated_client.get(reverse("appsec-applications-list"), query)
        assert response.status_code == 200
        assert {row["id"] for row in response.json()["data"]} == expected

    def test_groups_across_areas(self, authenticated_client, aws_provider):
        _cloud_finding(aws_provider, "cloud-1", "s3_bucket_public_access")
        _policy(aws_provider, "Public payroll bucket")
        AlertRule.objects.create(
            tenant_id=aws_provider.tenant_id,
            name="Public bucket alert",
            condition={"op": "any", "filter": {"severity": ["high"]}},
        )

        groups = _groups(
            authenticated_client.get(
                reverse("global-search-list"), {"filter[search]": "bucket"}
            )
        )

        assert groups["cloud_findings"]["count"] == 1
        hit = groups["cloud_findings"]["hits"][0]
        assert hit["id"] == "cloud-1"
        assert hit["area"] == "cloud"
        assert hit["check_id"] == "s3_bucket_public_access"
        assert groups["governance_findings"]["hits"][0]["subtitle"].startswith(
            "payroll-bucket"
        )
        assert groups["governance_findings"]["count"] == 1
        assert groups["governance_policies"]["hits"][0]["title"] == (
            "Public payroll bucket"
        )
        assert groups["alert_rules"]["hits"][0]["subtitle"] == "Enabled"
        assert "application_security_findings" in groups

    @pytest.mark.parametrize("text", ["S3 bucket", "s3 public", "public S3"])
    def test_issue_words_match_in_any_order(
        self, authenticated_client, aws_provider, text
    ):
        # One scan: search reads only the latest scan per provider.
        match = _cloud_finding(aws_provider, "cloud-1", "s3_bucket_public_access")
        _cloud_finding(aws_provider, "cloud-2", "iam_root_mfa_enabled", match.scan)

        groups = _groups(
            authenticated_client.get(
                reverse("global-search-list"), {"filter[search]": text}
            )
        )

        assert [hit["id"] for hit in groups["cloud_findings"]["hits"]] == ["cloud-1"]

    @pytest.mark.parametrize(
        "text", ["S3 bucket", "encryption s3", "payroll-data", "default_encryption"]
    )
    def test_cloud_findings_match_title_words_check_and_resource(
        self, authenticated_client, aws_provider, text
    ):
        # Prowler scans store check metadata with lower-case keys.
        _cloud_finding(
            aws_provider,
            "cloud-1",
            "s3_bucket_default_encryption",
            metadata={"checktitle": "S3 bucket has default encryption"},
            resource_name="payroll-data",
        )
        groups = _groups(
            authenticated_client.get(
                reverse("global-search-list"), {"filter[search]": text}
            )
        )
        assert groups["cloud_findings"]["count"] == 1
        assert groups["cloud_findings"]["hits"][0]["title"] == (
            "S3 bucket has default encryption"
        )

    def test_every_word_must_match(self, authenticated_client, aws_provider):
        _cloud_finding(
            aws_provider,
            "cloud-1",
            "s3_bucket_default_encryption",
            metadata={"checktitle": "S3 bucket has default encryption"},
        )
        groups = _groups(
            authenticated_client.get(
                reverse("global-search-list"), {"filter[search]": "s3 public"}
            )
        )
        assert groups["cloud_findings"]["count"] == 0

    def test_accounts_match_alias_or_uid(self, authenticated_client, aws_provider):
        aws_provider.alias = "Production"
        aws_provider.save()
        groups = _groups(
            authenticated_client.get(
                reverse("global-search-list"), {"filter[search]": "producti"}
            )
        )
        assert [hit["id"] for hit in groups["cloud_accounts"]["hits"]] == [
            str(aws_provider.id)
        ]

    def test_limited_role_sees_no_hidden_provider_data(
        self, authenticated_client_no_permissions_rbac, aws_provider
    ):
        _cloud_finding(aws_provider, "cloud-1", "s3_bucket_public_access")
        _policy(aws_provider, "Public payroll bucket")
        groups = _groups(
            authenticated_client_no_permissions_rbac.get(
                reverse("global-search-list"), {"filter[search]": "bucket"}
            )
        )
        for kind in (
            "cloud_findings",
            "governance_findings",
            "cloud_accounts",
            "governance_policies",
        ):
            assert groups[kind]["count"] == 0, kind
            assert groups[kind]["hits"] == [], kind

    def test_other_tenant_rows_are_hidden(self, authenticated_client, tenants_fixture):
        AlertRule.objects.create(
            tenant_id=tenants_fixture[1].id,
            name="Other tenant bucket",
            condition={},
        )
        groups = _groups(
            authenticated_client.get(
                reverse("global-search-list"), {"filter[search]": "bucket"}
            )
        )
        assert groups["alert_rules"]["count"] == 0

    def test_short_query_is_400(self, authenticated_client):
        response = authenticated_client.get(
            reverse("global-search-list"), {"filter[search]": "a"}
        )
        assert response.status_code == 400

    def test_requires_authentication(self, client):
        response = client.get(reverse("global-search-list"), {"filter[search]": "ab"})
        assert response.status_code == 401
