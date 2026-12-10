import { describe, expect, it } from "vitest";

import {
  humanizeCheckId,
  humanizeResourceType,
  shortResourceName,
} from "./readable-id";

describe("readable IDs", () => {
  it.each([
    [
      "sqs_queues_not_publicly_accessible",
      "SQS queues not publicly accessible",
    ],
    [
      "awslambda_function_no_secrets_in_code",
      "Lambda function no secrets in code",
    ],
    ["iam_root_mfa_enabled", "IAM root MFA enabled"],
    ["Already readable", "Already readable"],
  ])("check ID %s", (raw, expected) => {
    expect(humanizeCheckId(raw)).toBe(expected);
  });

  it.each([
    ["AwsIamUser", "IAM user"],
    ["AwsS3Bucket", "S3 bucket"],
    ["AwsEc2SecurityGroup", "EC2 security group"],
    ["AWS::S3::Bucket", "S3 bucket"],
    ["Microsoft.Storage/storageAccounts", "Storage account"],
  ])("resource type %s", (raw, expected) => {
    expect(humanizeResourceType(raw)).toBe(expected);
  });

  it.each([
    ["arn:aws:s3:::my-bucket", "my-bucket"],
    ["arn:aws:iam::123456789012:user/alice", "alice"],
    ["arn:aws:lambda:us-east-1:123456789012:function:pay", "pay"],
    ["https://github.com/acme/api", "github.com · api"],
    ["/subscriptions/1/resourceGroups/rg/providers/x/vm1", "vm1"],
    ["plain-name", "plain-name"],
  ])("resource name %s", (raw, expected) => {
    expect(shortResourceName(raw)).toBe(expected);
  });
});
