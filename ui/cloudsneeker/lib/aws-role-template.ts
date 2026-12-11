import { BRAND } from "@/cloudsneeker/brand";

// CloudFormation quick-create only fetches templates from Amazon S3. While the
// template is served from the web app, the console's "Upload a template file"
// flow takes its place and the user enters the parameter values by hand.
const CLOUDFORMATION_UPLOAD_URL =
  "https://console.aws.amazon.com/cloudformation/home#/stacks/create";

const S3_HOST = /^([a-z0-9.-]+\.)?s3([.-][a-z0-9-]+)*\.amazonaws\.com(\.cn)?$/;
const QUICK_CREATE_QUERY = "#/stacks/quickcreate?";
const PARAM_PREFIX = "param_";

export interface StackParameter {
  name: string;
  value: string;
}

export const isS3TemplateUrl = (url: string): boolean => {
  try {
    const parsed = new URL(url);
    return parsed.protocol === "https:" && S3_HOST.test(parsed.hostname);
  } catch {
    return false;
  }
};

export const cloudFormationNeedsUpload = (): boolean =>
  !isS3TemplateUrl(BRAND.cloudformationTemplateUrl);

export const templateFileName = (): string =>
  BRAND.cloudformationTemplateUrl.split("/").pop() ?? "";

/** Where the "create the role" buttons send the user. */
export const cloudFormationLaunchUrl = (quickCreateUrl: string): string =>
  cloudFormationNeedsUpload() ? CLOUDFORMATION_UPLOAD_URL : quickCreateUrl;

/** Stack name and parameters a quick-create link would have pre-filled. */
export const stackParameters = (quickCreateUrl: string): StackParameter[] => {
  const start = quickCreateUrl.indexOf(QUICK_CREATE_QUERY);
  if (start === -1) return [];
  const query = new URLSearchParams(
    quickCreateUrl.slice(start + QUICK_CREATE_QUERY.length),
  );
  const parameters: StackParameter[] = [];
  const stackName = query.get("stackName");
  if (stackName) parameters.push({ name: "Stack name", value: stackName });
  query.forEach((value, key) => {
    if (key.startsWith(PARAM_PREFIX)) {
      parameters.push({ name: key.slice(PARAM_PREFIX.length), value });
    }
  });
  return parameters;
};

/** Saves the template so the upload flow has a file to pick. */
export const downloadRoleTemplateForUpload = (): void => {
  if (!cloudFormationNeedsUpload()) return;
  const link = document.createElement("a");
  link.href = BRAND.cloudformationTemplateUrl;
  link.download = templateFileName();
  document.body.appendChild(link);
  link.click();
  link.remove();
};
