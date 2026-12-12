import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it, vi } from "vitest";

import { QueryDescription } from "@/app/(prowler)/attack-paths/(workflow)/query-builder/_components/query-description";
import { CredentialsRoleHelper } from "@/components/providers/workflow/credentials-role-helper";
import { M365CertificateCredentialsForm } from "@/components/providers/workflow/forms/select-credentials-type/m365/credentials-type/m365-certificate-credentials-form";
import type { AttackPathQuery } from "@/types/attack-paths";

import { BRAND } from "./brand";

// vitest.setup.ts turns docs links on for upstream suites; these surfaces must
// render the product default, where they are off.
vi.mock("@/cloudsneeker/brand", async (importOriginal) => {
  const actual = await importOriginal<typeof import("./brand")>();
  return {
    ...actual,
    BRAND: { ...actual.BRAND, showDocumentationLinks: false },
  };
});

vi.mock("@/components/providers/workflow/forms/fields", () => ({
  WizardInputField: () => null,
  WizardTextareaField: () => null,
}));

const builtInQuery: AttackPathQuery = {
  type: "attack-paths-scans",
  id: "aws-sts-privesc-assume-role",
  attributes: {
    name: "Role Assumption for Privilege Escalation (STS-001)",
    short_description: "Detect principals who can assume other IAM roles.",
    description: "Detect principals who can assume other IAM roles.",
    provider: "aws",
    attribution: null,
    documentation_link: {
      text: "Read the query guide",
      link: `${BRAND.docsUrl}/attack-paths/guide`,
    },
    parameters: [],
  },
};

const linkHrefs = () =>
  screen.queryAllByRole("link").map((link) => link.getAttribute("href"));

describe("documentation links with the product default", () => {
  it("hides the hub and documentation links of an attack path query", () => {
    render(<QueryDescription query={builtInQuery} />);

    expect(
      screen.getByText("Detect principals who can assume other IAM roles."),
    ).toBeInTheDocument();
    expect(screen.queryAllByRole("link")).toHaveLength(0);
  });

  it("keeps the role template link and drops the docs-hosted Terraform link", async () => {
    const user = userEvent.setup();
    render(
      <CredentialsRoleHelper
        externalId="tenant-1"
        templateLinks={{
          cloudformation: "https://templates.example.org/scan-role.yml",
          cloudformationQuickLink: "https://console.aws.amazon.com/qc",
          terraform: `${BRAND.docsUrl}/user-guide/providers/aws/templates/terraform`,
        }}
      />,
    );

    await user.click(
      screen.getByRole("button", { name: /other ways to create the role/i }),
    );

    const hrefs = linkHrefs();
    expect(
      screen.getByRole("link", { name: /create the iam role in aws/i }),
    ).toBeInTheDocument();
    expect(hrefs).toContain("https://templates.example.org/scan-role.yml");
    expect(hrefs.some((href) => href?.startsWith(BRAND.docsUrl))).toBe(false);
  });

  it("hides the M365 certificate guide link", () => {
    render(<M365CertificateCredentialsForm control={{} as never} />);

    expect(screen.getByText(/must be base64 encoded/)).toBeInTheDocument();
    expect(screen.queryAllByRole("link")).toHaveLength(0);
  });
});
