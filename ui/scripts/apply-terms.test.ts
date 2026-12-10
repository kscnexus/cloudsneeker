import { describe, expect, it } from "vitest";

import { TERM_RENAMES } from "@/cloudsneeker/terms";

import { compileRenames, transformSource } from "./apply-terms.mjs";

const rules = compileRenames(TERM_RENAMES);
const rewrite = (source: string, fileName = "page.tsx") =>
  transformSource(fileName, source, rules).output;

describe("apply-terms", () => {
  it("renames JSX text and display props", () => {
    const source = `const A = () => <Card title="Findings">Muted findings</Card>;`;
    expect(rewrite(source)).toBe(
      `const A = () => <Card title="Issues">Hidden issues</Card>;`,
    );
  });

  it("puts the right article before a renamed noun", () => {
    expect(rewrite(`const a = "Mute a finding";`, "a.ts")).toBe(
      `const a = "Hide an issue";`,
    );
  });

  it("leaves module paths, URLs, query keys and API tokens alone", () => {
    const source = [
      `import { x } from "@/components/findings/table";`,
      `const url = "/findings?filter[muted]=false";`,
      `const type = "findings";`,
      `const key = "provider_type";`,
      `const cls = <div className="provider-card" />;`,
    ].join("\n");
    expect(rewrite(source)).toBe(source);
  });

  it("renames only the static parts of a template", () => {
    const source = "const s = `${count} findings in ${provider}`;";
    expect(rewrite(source, "a.ts")).toBe(
      "const s = `${count} issues in ${provider}`;",
    );
  });

  it("keeps JSON keys inside prose", () => {
    const source = `const s = 'Use { "provider": "aws" } for one provider';`;
    expect(rewrite(source, "a.ts")).toBe(
      `const s = 'Use { "provider": "aws" } for one connection';`,
    );
  });
});
