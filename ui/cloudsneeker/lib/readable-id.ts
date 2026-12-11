// Readable names for machine identifiers (check IDs, resource types, ARNs,
// URLs). Screens show these and keep the full ID in a tooltip with a copy
// button (components/readable-id.tsx).

const SERVICE_NAMES: Readonly<Record<string, string>> = {
  awslambda: "Lambda",
  cloudtrail: "CloudTrail",
  cloudwatch: "CloudWatch",
  cloudformation: "CloudFormation",
  cloudfront: "CloudFront",
  dynamodb: "DynamoDB",
  elbv2: "ELBv2",
  guardduty: "GuardDuty",
  opensearch: "OpenSearch",
  securityhub: "Security Hub",
  secretsmanager: "Secrets Manager",
  apigateway: "API Gateway",
  apigatewayv2: "API Gateway v2",
  entra: "Entra",
  defender: "Defender",
  cosmosdb: "Cosmos DB",
  keyvault: "Key Vault",
  cloudsql: "Cloud SQL",
  cloudstorage: "Cloud Storage",
  bigquery: "BigQuery",
};

const ACRONYMS = new Set([
  "acl",
  "acm",
  "ami",
  "api",
  "arn",
  "aws",
  "cmk",
  "dms",
  "dns",
  "ebs",
  "ec2",
  "ecr",
  "ecs",
  "efs",
  "eks",
  "elb",
  "emr",
  "gcp",
  "http",
  "https",
  "iam",
  "ip",
  "kms",
  "mfa",
  "mq",
  "rds",
  "s3",
  "ses",
  "sns",
  "sqs",
  "ssh",
  "ssm",
  "ssl",
  "tls",
  "vm",
  "vpc",
  "waf",
]);

const word = (token: string): string =>
  SERVICE_NAMES[token] ??
  (ACRONYMS.has(token.toLowerCase())
    ? token.toUpperCase()
    : token.toLowerCase());

const sentence = (tokens: string[]): string => {
  const text = tokens.filter(Boolean).map(word).join(" ");
  return text ? text.charAt(0).toUpperCase() + text.slice(1) : text;
};

/** `sqs_queues_not_publicly_accessible` -> "SQS queues not publicly accessible". */
export const humanizeCheckId = (checkId: string): string =>
  /^[a-z0-9]+(_[a-z0-9]+)+$/.test(checkId)
    ? sentence(checkId.split("_"))
    : checkId;

/** `AwsIamUser` -> "IAM user", `AWS::S3::Bucket` -> "S3 bucket". */
export const humanizeResourceType = (type: string): string => {
  if (!type) return type;
  // Azure types name a collection ("Microsoft.Storage/storageAccounts").
  const azure = /^Microsoft\.[^/]+\/(.+)$/.exec(type);
  const parts = azure
    ? [
        azure[1]
          .split("/")
          .pop()!
          .replace(/([^s])s$/, "$1"),
      ]
    : type.includes("::")
      ? type.split("::").slice(1)
      : [type.replace(/^Aws(?=[A-Z])/, "")];
  const tokens = parts.flatMap((part) =>
    part
      .replace(/([a-z0-9])([A-Z])/g, "$1 $2")
      .replace(/([A-Z]+)([A-Z][a-z])/g, "$1 $2")
      .split(/[\s_/.-]+/),
  );
  return sentence(tokens);
};

/** Last meaningful segment of an ARN, URL or path; anything else unchanged. */
export const shortResourceName = (value: string): string => {
  if (!value) return value;
  if (value.startsWith("arn:")) {
    const resource = value.split(":").slice(5).join(":");
    return resource.split(/[/:]/).filter(Boolean).pop() || value;
  }
  if (/^https?:\/\//.test(value)) {
    try {
      const url = new URL(value);
      const last = url.pathname.split("/").filter(Boolean).pop();
      return last ? `${url.hostname} · ${last}` : url.hostname;
    } catch {
      return value;
    }
  }
  if (value.startsWith("/") && value.includes("/", 1)) {
    return value.split("/").filter(Boolean).pop() || value;
  }
  return value;
};

/** True when a readable name differs from the raw ID (worth a tooltip). */
export const isShortened = (raw: string, shown: string): boolean =>
  Boolean(raw) && raw !== shown;
