import { render, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, describe, expect, it, vi } from "vitest";

import { RoleTemplateUploadSteps } from "@/cloudsneeker/components/role-template-upload-steps";
import { CredentialsRoleHelper } from "@/components/providers/workflow/credentials-role-helper";
import {
  getAWSCredentialsTemplateLinks,
  getAWSOrgDeploymentQuickLink,
} from "@/lib/external-urls";

import { BRAND } from "../brand";

import {
  cloudFormationLaunchUrl,
  cloudFormationNeedsUpload,
  isS3TemplateUrl,
  stackParameters,
} from "./aws-role-template";

// vitest.setup.ts gives upstream suites an S3 template; use the shipped URL.
vi.mock("@/cloudsneeker/brand", async (importOriginal) => {
  const actual = await importOriginal<typeof import("../brand")>();
  return { ...actual, BRAND: { ...actual.BRAND } };
});

const UPLOAD_URL =
  "https://console.aws.amazon.com/cloudformation/home#/stacks/create";

describe("aws-role-template", () => {
  afterEach(() => {
    vi.restoreAllMocks();
  });

  it("recognises Amazon S3 template URLs only", () => {
    expect(
      isS3TemplateUrl("https://bucket.s3.eu-west-2.amazonaws.com/t.yml"),
    ).toBe(true);
    expect(isS3TemplateUrl("https://s3.us-east-1.amazonaws.com/b/t.yml")).toBe(
      true,
    );
    expect(isS3TemplateUrl("https://bucket.s3.amazonaws.com/t.yml")).toBe(true);
    expect(isS3TemplateUrl(BRAND.cloudformationTemplateUrl)).toBe(false);
    expect(isS3TemplateUrl("https://s3.amazonaws.com.evil.test/t.yml")).toBe(
      false,
    );
    expect(isS3TemplateUrl("not a url")).toBe(false);
  });

  it("serves the shipped template from the web app, so quick-create is replaced by upload", () => {
    expect(BRAND.cloudformationTemplateUrl).toBe(
      "https://cloudsneeker.vercel.app/templates/cloudsneeker-scan-role.yml",
    );
    expect(cloudFormationNeedsUpload()).toBe(true);
    expect(cloudFormationLaunchUrl("https://quick")).toBe(UPLOAD_URL);
  });

  it("lists the stack name and parameters a quick-create link carries", () => {
    const link = getAWSOrgDeploymentQuickLink({
      externalId: "ext-123",
      organizationalUnitId: "r-abcd",
    });

    expect(stackParameters(link)).toEqual([
      { name: "Stack name", value: BRAND.cloudformationStackName },
      { name: "ExternalId", value: "ext-123" },
      { name: "EnableOrganizations", value: "true" },
      { name: "DeployLocalRole", value: "true" },
      { name: "DeployStackSet", value: "true" },
      { name: "AWSOrganizationalUnitId", value: "r-abcd" },
    ]);
    expect(stackParameters("https://example.com")).toEqual([]);
  });

  it("downloads the template and opens the upload page from the role helper", async () => {
    const user = userEvent.setup();
    const clicked: HTMLAnchorElement[] = [];
    vi.spyOn(HTMLAnchorElement.prototype, "click").mockImplementation(function (
      this: HTMLAnchorElement,
    ) {
      clicked.push(this);
    });
    render(
      <CredentialsRoleHelper
        externalId="ext-123"
        templateLinks={getAWSCredentialsTemplateLinks("ext-123")}
      />,
    );

    const button = screen.getByRole("link", {
      name: /create the iam role in aws/i,
    });
    expect(button).toHaveAttribute("href", UPLOAD_URL);

    await user.click(button);

    const download = clicked.find((link) => link.download);
    expect(download?.href).toBe(BRAND.cloudformationTemplateUrl);
    expect(download?.download).toBe("cloudsneeker-scan-role.yml");
  });

  it("tells the user which values to enter on the upload page", () => {
    render(
      <RoleTemplateUploadSteps
        quickCreateUrl={
          getAWSCredentialsTemplateLinks("ext-123").cloudformationQuickLink
        }
      />,
    );

    const steps = screen.getByRole("list", { name: "CloudFormation steps" });
    expect(within(steps).getByText("Upload a template file")).toBeVisible();
    expect(within(steps).getByText("ExternalId")).toBeVisible();
    expect(within(steps).getByText("ext-123")).toBeVisible();
    expect(steps).not.toHaveTextContent(/prowler/i);
  });
});
