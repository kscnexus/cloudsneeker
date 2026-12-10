import { describe, expect, it } from "vitest";

import {
  issueListTitle,
  problemTitle,
  rewriteAsProblem,
} from "./problem-title";

describe("problemTitle", () => {
  it("uses the hand-written title for a known check", () => {
    expect(
      problemTitle(
        "Lambda function code contains no hardcoded secrets",
        "awslambda_function_no_secrets_in_code",
      ),
    ).toBe("Secrets are hardcoded in Lambda code");
  });

  it.each([
    [
      "Security group does not allow ingress from 0.0.0.0/0",
      "Security group allows ingress from 0.0.0.0/0",
    ],
    [
      "VPC security groups do not allow open egress to the internet",
      "VPC security groups allow open egress to the internet",
    ],
    [
      "Lambda function code contains no hardcoded secrets",
      "Lambda function code contains hardcoded secrets",
    ],
    [
      "SQS queue is not publicly accessible",
      "SQS queue is publicly accessible",
    ],
    [
      "Vercel project has no secret-like environment variables",
      "Vercel project has secret-like environment variables",
    ],
    [
      "API Gateway REST API stage has logging enabled",
      "API Gateway REST API stage does not have logging enabled",
    ],
    ["S3 bucket has bucket ACLs disabled", "S3 bucket has bucket ACLs enabled"],
    ["Ensure MFA is enabled for root", "MFA is not enabled for root"],
    [
      "ECS task set does not automatically assign a public IP address",
      "ECS task set automatically assigns a public IP address",
    ],
    [
      "RDS cluster uses a non-default port",
      "RDS cluster does not use a non-default port",
    ],
    [
      "Non-admin users cannot create groups",
      "Non-admin users can create groups",
    ],
  ])("rewrites %j", (title, expected) => {
    expect(rewriteAsProblem(title)).toBe(expected);
  });

  it("keeps a title it cannot restate", () => {
    expect(rewriteAsProblem("Spot-check S3 bucket objects")).toBe(
      "Spot-check S3 bucket objects",
    );
  });
});

describe("issueListTitle", () => {
  it("restates only open issues", () => {
    expect(issueListTitle("SQS queue is not public", "x", "FAIL")).toBe(
      "SQS queue is public",
    );
    expect(issueListTitle("SQS queue is not public", "x", "FAIL", true)).toBe(
      "SQS queue is not public",
    );
    expect(issueListTitle("SQS queue is not public", "x", "PASS")).toBe(
      "SQS queue is not public",
    );
  });
});
