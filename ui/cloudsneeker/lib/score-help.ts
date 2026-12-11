// What each score and count measures, shown in the ⓘ tooltip next to it.
// Keep in step with api/.../reports/data/common.py (security_score,
// compliance_score), executive.py (DOMAIN_WEIGHTS) and governance.py
// (governance_score): every screen quotes these from here.

import type { RiskDomain } from "@/cloudsneeker/lib/risk-overview";

const CRITICAL_CAP = "An open critical finding caps the score at 79 (grade C).";

export const SCORE_HELP = {
  overall:
    "Weighted average of the area scores that have data: cloud posture 40%, application security 30%, compliance 20%, cloud governance 10%. Grades: A 90+, B 80+, C 70+, D 60+, F below 60.",
  compliance:
    "Requirements passed out of all requirements, across every framework in the latest scan of each cloud account. Manual requirements count as not passed. ThreatScore is a separate risk score and is not included.",
  sources:
    "Cloud accounts you connected. Repositories and container images added in Application Security are counted separately.",
} as const;

export const RISK_DOMAIN_HELP: Record<RiskDomain, string> = {
  cloud: `Severity-weighted share of passed checks in the latest scan of each cloud account (critical 10, high 5, medium 2, low 0.5). ${CRITICAL_CAP}`,
  application: `Severity-weighted share of passed checks in the latest scan of each target. Scanners that report only problems score lower as weighted open findings grow: 50 weighted points halve the score. ${CRITICAL_CAP}`,
  compliance: SCORE_HELP.compliance,
  governance:
    "Share of cloud governance policies that matched no resources in their latest run.",
};
