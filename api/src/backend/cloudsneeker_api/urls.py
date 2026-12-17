"""Cloudsneeker routes.

Mounted under ``/api/v1/`` by a single hook in ``config/urls.py``.

* Product brand stays under ``cloudsneeker/`` so it never collides with
  upstream paths.
* Alerts, scan-configurations, and ingestions use the contracts the existing
  UI already calls. Those paths are absent from the open-source API tree; when
  upstream adds them, re-point these ViewSets or drop the Cloudsneeker copies.
"""

from cloudsneeker_api.views import BrandView
from cloudsneeker_api.views_appsec import (  # ASPM
    AppSecApplicationViewSet,
    AppSecComponentViewSet,
    AppSecFindingViewSet,
    AppSecPlatformViewSet,
    AppSecPolicyViewSet,
    AppSecSbomViewSet,
    AppSecScanProfileViewSet,
)
from cloudsneeker_api.views_area_findings import AreaFindingViewSet  # Area findings
from cloudsneeker_api.views_audit import AuditEventViewSet  # Audit log (EB-007)
from cloudsneeker_api.views_bitbucket import BitbucketRepositoriesView
from cloudsneeker_api.views_content_releases import ContentReleasesView  # EB-049
from cloudsneeker_api.views_content_versions import ContentVersionsView  # EB-048
from cloudsneeker_api.views_custodian_library import CustodianLibraryViewSet
from cloudsneeker_api.views_email import EmailDeliveryConfigViewSet
from cloudsneeker_api.views_features import (
    AlertEventViewSet,
    AlertRecipientConfirmView,
    AlertRecipientUnsubscribeView,
    AlertRecipientViewSet,
    AlertRuleViewSet,
    AlertSlackChannelsView,
    CustodianPolicyViewSet,
    CustodianRunViewSet,
    IngestionViewSet,
    ScanConfigurationViewSet,
)
from cloudsneeker_api.views_github import GithubRepositoriesView
from cloudsneeker_api.views_mfa import (  # Multi-factor authentication (EB-008)
    MfaDisableView,
    MfaEnrolmentConfirmView,
    MfaEnrolmentView,
    MfaPolicyView,
    MfaRecoveryCodesView,
    MfaStatusView,
)
from cloudsneeker_api.views_operator import (  # Operator console (Phase 1)
    EntitlementsView,
    OperatorAuditListView,
    OperatorHealthView,
    OperatorListView,
    OperatorMeView,
    OperatorPlanDetailView,
    OperatorPlanListView,
    OperatorSubscriptionView,
    OperatorTenantDetailView,
    OperatorTenantInvitationView,
    OperatorTenantListView,
    OperatorTenantUsageView,
    OperatorUserPasswordResetView,
)
from cloudsneeker_api.views_reports import (
    ReportRunViewSet,
    ReportScheduleViewSet,
    ReportShareLinkViewSet,
    ReportTypeViewSet,
    SharedReportView,
)
from cloudsneeker_api.views_search import GlobalSearchViewSet  # Global search
from cloudsneeker_api.views_seeker_ai import SeekerAiRequestViewSet
from cloudsneeker_api.views_slack import (
    SlackChannelsView,
    SlackOAuthAuthorizeUrlView,
    SlackOAuthExchangeView,
)
from cloudsneeker_api.views_slack_app import SlackAppConfigViewSet
from cloudsneeker_api.views_sso import SsoPolicyView  # SAML hardening (EB-009)
from cloudsneeker_api.views_triage import (
    FindingTriageViewSet,  # Finding triage (EB-010)
)
from cloudsneeker_api.views_trivy import TrivyRunViewSet, TrivyTargetViewSet
from django.urls import include, path
from rest_framework_nested import routers

router = routers.DefaultRouter(trailing_slash=False)
router.register(
    r"scan-configurations", ScanConfigurationViewSet, basename="scan-configurations"
)
router.register(r"alerts/rules", AlertRuleViewSet, basename="alert-rules")
router.register(r"alerts/events", AlertEventViewSet, basename="alert-events")
router.register(
    r"alerts/recipients", AlertRecipientViewSet, basename="alert-recipients"
)
router.register(r"ingestions", IngestionViewSet, basename="ingestions")
router.register(
    r"email-delivery-config",
    EmailDeliveryConfigViewSet,
    basename="email-delivery-config",
)
router.register(
    r"slack-app-config",
    SlackAppConfigViewSet,
    basename="slack-app-config",
)
router.register(
    r"custodian-policies", CustodianPolicyViewSet, basename="custodian-policies"
)
router.register(r"custodian-runs", CustodianRunViewSet, basename="custodian-runs")
router.register(
    r"custodian-library", CustodianLibraryViewSet, basename="custodian-library"
)
router.register(r"trivy-targets", TrivyTargetViewSet, basename="trivy-targets")
router.register(r"trivy-runs", TrivyRunViewSet, basename="trivy-runs")
# --- Application security posture management (ASPM) ---
router.register(
    r"appsec-applications", AppSecApplicationViewSet, basename="appsec-applications"
)
router.register(
    r"appsec-scan-profiles", AppSecScanProfileViewSet, basename="appsec-scan-profiles"
)
router.register(r"appsec-policies", AppSecPolicyViewSet, basename="appsec-policies")
router.register(r"appsec-findings", AppSecFindingViewSet, basename="appsec-findings")
router.register(r"appsec-sboms", AppSecSbomViewSet, basename="appsec-sboms")
router.register(
    r"appsec-components", AppSecComponentViewSet, basename="appsec-components"
)
router.register(r"appsec", AppSecPlatformViewSet, basename="appsec")
# --- End ASPM ---
router.register(r"report-types", ReportTypeViewSet, basename="report-types")
router.register(r"report-runs", ReportRunViewSet, basename="report-runs")
router.register(r"report-schedules", ReportScheduleViewSet, basename="report-schedules")
router.register(
    r"report-share-links", ReportShareLinkViewSet, basename="report-share-links"
)

# --- Audit log (EB-007) ---
router.register(r"audit-events", AuditEventViewSet, basename="audit-events")

# --- Finding triage (EB-010) ---
router.register(r"finding-triages", FindingTriageViewSet, basename="finding-triages")
router.register(r"area-findings", AreaFindingViewSet, basename="area-findings")
router.register(r"search", GlobalSearchViewSet, basename="global-search")
# Assistant request metering (EB-080).
router.register(
    r"seeker-ai/requests", SeekerAiRequestViewSet, basename="seeker-ai-requests"
)

# Paths keyed by the finding UID that the inherited findings UI calls. ``path``
# accepts UIDs with ``/`` (the UI URL-encodes them; Django decodes before
# matching). Upstream ``findings/{pk}`` routes never match: their pk excludes
# ``/`` and ``.``.
finding_triage_urlpatterns = [
    path(
        "findings/<path:finding_uid>/triage/notes/<uuid:note_id>",
        FindingTriageViewSet.as_view(
            {"patch": "uid_note_detail", "delete": "uid_note_detail"}
        ),
        name="finding-uid-triage-note-detail",
    ),
    path(
        "findings/<path:finding_uid>/triage/notes",
        FindingTriageViewSet.as_view({"get": "uid_notes", "post": "uid_notes"}),
        name="finding-uid-triage-notes",
    ),
    path(
        "findings/<path:finding_uid>/triage",
        FindingTriageViewSet.as_view({"get": "uid_retrieve", "patch": "uid_update"}),
        name="finding-uid-triage",
    ),
]
# --- End finding triage (EB-010) ---

# --- Operator console (Phase 1) ---
# Cross-tenant routes for platform operators only (``PlatformOperator``);
# everyone else gets 404. ``entitlements`` is the tenant's own plan.
operator_urlpatterns = [
    path("entitlements", EntitlementsView.as_view(), name="entitlements"),
    path("operator/me", OperatorMeView.as_view(), name="operator-me"),
    path(
        "operator/tenants",
        OperatorTenantListView.as_view(),
        name="operator-tenant-list",
    ),
    path(
        "operator/tenants/<uuid:tenant_id>",
        OperatorTenantDetailView.as_view(),
        name="operator-tenant-detail",
    ),
    path(
        "operator/tenants/<uuid:tenant_id>/usage-snapshots",
        OperatorTenantUsageView.as_view(),
        name="operator-tenant-usage",
    ),
    path(
        "operator/tenants/<uuid:tenant_id>/invitations",
        OperatorTenantInvitationView.as_view(),
        name="operator-tenant-invitation",
    ),
    path(
        "operator/tenants/<uuid:tenant_id>/users/<uuid:user_id>/password-reset",
        OperatorUserPasswordResetView.as_view(),
        name="operator-user-password-reset",
    ),
    path(
        "operator/subscriptions/<uuid:tenant_id>",
        OperatorSubscriptionView.as_view(),
        name="operator-subscription-detail",
    ),
    path("operator/plans", OperatorPlanListView.as_view(), name="operator-plan-list"),
    path(
        "operator/plans/<slug:code>",
        OperatorPlanDetailView.as_view(),
        name="operator-plan-detail",
    ),
    path(
        "operator/operators", OperatorListView.as_view(), name="operator-operator-list"
    ),
    path(
        "operator/audit-events",
        OperatorAuditListView.as_view(),
        name="operator-audit-list",
    ),
    path("operator/health", OperatorHealthView.as_view(), name="operator-health"),
]
# --- End operator console ---

# --- Multi-factor authentication (EB-008) ---
mfa_urlpatterns = [
    path("mfa", MfaStatusView.as_view(), name="mfa-status"),
    path("mfa/enrolment", MfaEnrolmentView.as_view(), name="mfa-enrolment"),
    path(
        "mfa/enrolment/confirm",
        MfaEnrolmentConfirmView.as_view(),
        name="mfa-enrolment-confirm",
    ),
    path(
        "mfa/recovery-codes",
        MfaRecoveryCodesView.as_view(),
        name="mfa-recovery-codes",
    ),
    path("mfa/disable", MfaDisableView.as_view(), name="mfa-disable"),
    path("mfa/policy", MfaPolicyView.as_view(), name="mfa-policy"),
    path("sso/policy", SsoPolicyView.as_view(), name="sso-policy"),
]
# --- End multi-factor authentication ---

urlpatterns = [
    path("cloudsneeker/brand", BrandView.as_view(), name="cloudsneeker-brand"),
    path(
        "alerts/slack-channels",
        AlertSlackChannelsView.as_view(),
        name="alert-slack-channels",
    ),
    path(
        "alerts/recipients/confirm",
        AlertRecipientConfirmView.as_view(),
        name="alert-recipient-confirm",
    ),
    path(
        "alerts/recipients/unsubscribe",
        AlertRecipientUnsubscribeView.as_view(),
        name="alert-recipient-unsubscribe",
    ),
    path(
        "integrations/slack/oauth/authorize-url",
        SlackOAuthAuthorizeUrlView.as_view(),
        name="slack-oauth-authorize-url",
    ),
    path(
        "integrations/slack/oauth/exchange",
        SlackOAuthExchangeView.as_view(),
        name="slack-oauth-exchange",
    ),
    path(
        "integrations/<uuid:integration_id>/slack/channels",
        SlackChannelsView.as_view(),
        name="slack-channels",
    ),
    path(
        "bitbucket/repositories",
        BitbucketRepositoriesView.as_view(),
        name="bitbucket-repositories",
    ),
    path(
        "github/providers/<uuid:pk>/repositories",
        GithubRepositoriesView.as_view(),
        name="github-repositories",
    ),
    path("content-versions", ContentVersionsView.as_view(), name="content-versions"),
    path("content-releases", ContentReleasesView.as_view(), name="content-releases"),
    path(
        "shared-reports/<str:token>",
        SharedReportView.as_view(),
        name="shared-report",
    ),
    *finding_triage_urlpatterns,  # Finding triage (EB-010)
    *operator_urlpatterns,  # Operator console (Phase 1)
    *mfa_urlpatterns,  # Multi-factor authentication (EB-008)
    path("", include(router.urls)),
]
