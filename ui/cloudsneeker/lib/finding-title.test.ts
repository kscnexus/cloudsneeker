import { describe, expect, it } from "vitest";

import { failingFindingTitle, findingListTitle } from "./finding-title";

describe("failingFindingTitle", () => {
  it.each([
    [
      "Lambda function code contains no hardcoded secrets",
      "Hardcoded secrets in Lambda function code",
    ],
    [
      "SQS queue policy does not allow public access",
      "SQS queue policy allows public access",
    ],
    [
      "S3 bucket is not publicly accessible",
      "S3 bucket is publicly accessible",
    ],
    [
      "Security groups do not allow SSH from the Internet",
      "Security groups allow SSH from the Internet",
    ],
    [
      "ECS task definition has no privileged containers",
      "ECS task definition has privileged containers",
    ],
    [
      "CloudWatch log group contains no secrets in its log events",
      "CloudWatch log group contains secrets in its log events",
    ],
    [
      "IAM role does not have AmazonBedrockFullAccess managed policy attached",
      "IAM role has AmazonBedrockFullAccess managed policy attached",
    ],
    [
      "Amazon EC2 Transit Gateway does not automatically accept shared VPC attachments",
      "Amazon EC2 Transit Gateway automatically accepts shared VPC attachments",
    ],
    [
      "Security group does not allow ingress from 0.0.0.0/0 or ::/0 to FTP ports 20 or 21",
      "Security group allows ingress from 0.0.0.0/0 or ::/0 to FTP ports 20 or 21",
    ],
    [
      "Transport rule does not whitelist any domains",
      "Transport rule whitelists any domains",
    ],
    [
      "AWS account root user has not been used in the last day",
      "AWS account root user has been used in the last day",
    ],
    ["Root account has MFA enabled", "Root account does not have MFA enabled"],
    ["EBS volume is encrypted", "EBS volume is not encrypted"],
  ])("%s → %s", (passing, failing) => {
    expect(failingFindingTitle(passing)).toBe(failing);
  });

  it.each([
    // Second clause: negating only the first half would misstate the check.
    "Amazon ECS task definition does not use host network mode, or non-privileged containers specify a non-root user",
    "SSM document is not public and shared only with trusted AWS accounts",
    "Pod containers have no added Linux capabilities and include capability drops when capabilities are defined",
    "IAM Access Analyzer analyzer is active and has no active findings",
    // Two negations.
    "Compute instance is not public and does not use default service account",
    // No rule fits.
    "CloudTrail trail logs management events for read and write operations",
    "",
  ])("keeps %j", (title) => {
    expect(failingFindingTitle(title)).toBe(title);
  });
});

describe("findingListTitle", () => {
  const title = "S3 bucket is not publicly accessible";

  it("rewords failing findings", () => {
    expect(findingListTitle(title, "FAIL")).toBe(
      "S3 bucket is publicly accessible",
    );
  });

  it.each(["PASS", "MANUAL", undefined, null])(
    "keeps the check wording for %s",
    (status) => {
      expect(findingListTitle(title, status)).toBe(title);
    },
  );
});
