// Rewrites display text in the web app with TERM_RENAMES from
// cloudsneeker/terms.ts. Runs at build time on a throwaway checkout (like
// rebrand.py), so the source keeps upstream wording and stays mergeable.
//
//   node scripts/apply-terms.mjs            # dry run: files and counts
//   node scripts/apply-terms.mjs --apply    # rewrite in place
//   node scripts/apply-terms.mjs --check    # fail if an old term is left
//
// Only JSX text and string/template literals that read as prose change:
// module specifiers, paths, URLs and single lowercase tokens (API types,
// query keys) are never touched.

import { readFileSync, readdirSync, statSync, writeFileSync } from "node:fs";
import { dirname, join, relative } from "node:path";
import { fileURLToPath } from "node:url";

import ts from "typescript";

const UI_ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const SOURCE_DIRS = [
  "app",
  "components",
  "cloudsneeker",
  "lib",
  "actions",
  "types",
  "hooks",
  "config",
  "store",
];
// LLM prompts name tools and API fields; the model writes its own wording.
const EXCLUDED_FILES = new Set([
  "cloudsneeker/lighthouse-prompt.ts",
  "cloudsneeker/lighthouse-tools.ts",
  "cloudsneeker/terms.ts",
]);
const EXCLUDED_DIRS = [
  "lib/lighthouse/",
  "lib/lighthouse-v1/",
  "__tests__/",
  "tests/",
];

export const loadRenames = async () => {
  const source = readFileSync(join(UI_ROOT, "cloudsneeker/terms.ts"), "utf8");
  const { outputText } = ts.transpileModule(source, {
    compilerOptions: {
      module: ts.ModuleKind.ESNext,
      target: ts.ScriptTarget.ES2022,
    },
  });
  const url = `data:text/javascript;base64,${Buffer.from(outputText).toString("base64")}`;
  return (await import(url)).TERM_RENAMES;
};

const escape = (text) => text.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");

/** One regex per rename; a term inside a path, key or identifier is skipped. */
export const compileRenames = (renames) =>
  renames.map(([from, to]) => ({
    from,
    to,
    pattern: new RegExp(
      `(?<![\\w\\-./:\\[@#$"'])${escape(from)}(?![\\w\\-/\\]="'])`,
      "g",
    ),
  }));

/** Literal text that a user reads, as opposed to a key, path or type tag. */
export const isProse = (text) => {
  const trimmed = text.trim();
  if (!trimmed) return false;
  if (trimmed.includes("://") || trimmed.includes("filter[")) return false;
  if (/^[/#.@]/.test(trimmed)) return false;
  return /\s/.test(trimmed) || /^[A-Z]/.test(trimmed);
};

export const renameText = (text, rules) => {
  let result = text;
  for (const rule of rules) result = result.replace(rule.pattern, rule.to);
  return result;
};

const isModuleSpecifier = (node) => {
  const parent = node.parent;
  return (
    ts.isImportDeclaration(parent) ||
    ts.isExportDeclaration(parent) ||
    ts.isExternalModuleReference(parent) ||
    (ts.isLiteralTypeNode(parent) && ts.isImportTypeNode(parent.parent)) ||
    (ts.isCallExpression(parent) &&
      (parent.expression.kind === ts.SyntaxKind.ImportKeyword ||
        (ts.isIdentifier(parent.expression) &&
          ["require", "cn", "clsx", "cva"].includes(parent.expression.text))))
  );
};

const isClassAttribute = (node) => {
  for (let current = node.parent; current; current = current.parent) {
    if (ts.isJsxAttribute(current)) {
      return /className$|^data-|^(href|src|id|key)$/.test(
        current.name.getText(),
      );
    }
    if (ts.isJsxElement(current) || ts.isJsxSelfClosingElement(current)) {
      return false;
    }
  }
  return false;
};

/** Text edits for one file, as [start, end, replacement]. */
export const collectEdits = (sourceFile, rules) => {
  const edits = [];
  const consider = (node, start, end, raw) => {
    if (!isProse(raw)) return;
    const next = renameText(raw, rules);
    if (next !== raw) edits.push([start, end, next]);
  };
  const visit = (node) => {
    if (ts.isJsxText(node)) {
      const raw = node.getFullText();
      const next = renameText(raw, rules);
      if (next !== raw) edits.push([node.getFullStart(), node.getEnd(), next]);
    } else if (
      (ts.isStringLiteral(node) || ts.isNoSubstitutionTemplateLiteral(node)) &&
      !isModuleSpecifier(node) &&
      !isClassAttribute(node) &&
      !(ts.isExpressionStatement(node.parent) && /^use /.test(node.text))
    ) {
      // Edit the inner text so quotes and escapes stay as written.
      const start = node.getStart() + 1;
      const end = node.getEnd() - 1;
      consider(node, start, end, sourceFile.text.slice(start, end));
    } else if (ts.isTemplateExpression(node) && !isClassAttribute(node)) {
      const parts = [node.head, ...node.templateSpans.map((s) => s.literal)];
      const whole = parts.map((part) => part.text).join(" ");
      if (isProse(whole)) {
        for (const part of parts) {
          const start = part.getStart() + 1;
          const closing = ts.isTemplateTail(part) ? 1 : 2;
          const end = part.getEnd() - closing;
          const raw = sourceFile.text.slice(start, end);
          const next = renameText(raw, rules);
          if (next !== raw) edits.push([start, end, next]);
        }
      }
    }
    ts.forEachChild(node, visit);
  };
  visit(sourceFile);
  return edits;
};

export const transformSource = (fileName, text, rules) => {
  const kind = fileName.endsWith(".tsx") ? ts.ScriptKind.TSX : ts.ScriptKind.TS;
  const sourceFile = ts.createSourceFile(
    fileName,
    text,
    ts.ScriptTarget.Latest,
    true,
    kind,
  );
  const edits = collectEdits(sourceFile, rules).sort((a, b) => b[0] - a[0]);
  let output = text;
  for (const [start, end, replacement] of edits) {
    output = output.slice(0, start) + replacement + output.slice(end);
  }
  return { output, count: edits.length };
};

const listFiles = (dir) => {
  const result = [];
  for (const entry of readdirSync(dir)) {
    if (entry === "node_modules" || entry.startsWith(".")) continue;
    const path = join(dir, entry);
    if (statSync(path).isDirectory()) result.push(...listFiles(path));
    else if (/\.tsx?$/.test(entry) && !/\.(test|spec|d)\.tsx?$/.test(entry)) {
      result.push(path);
    }
  }
  return result;
};

const targetFiles = () =>
  SOURCE_DIRS.flatMap((dir) => {
    try {
      return listFiles(join(UI_ROOT, dir));
    } catch {
      return [];
    }
  }).filter((path) => {
    const rel = relative(UI_ROOT, path).replaceAll("\\", "/");
    return (
      !EXCLUDED_FILES.has(rel) &&
      !EXCLUDED_DIRS.some((dir) => rel.includes(dir))
    );
  });

const main = async () => {
  const mode = process.argv.includes("--apply")
    ? "apply"
    : process.argv.includes("--check")
      ? "check"
      : "dry-run";
  const rules = compileRenames(await loadRenames());
  let files = 0;
  let total = 0;
  for (const path of targetFiles()) {
    const text = readFileSync(path, "utf8");
    const { output, count } = transformSource(path, text, rules);
    if (count === 0) continue;
    files += 1;
    total += count;
    const rel = relative(UI_ROOT, path).replaceAll("\\", "/");
    if (mode === "apply") writeFileSync(path, output);
    else console.log(`${rel}: ${count}`);
  }
  console.log(`${mode}: ${total} display strings in ${files} files`);
  if (mode === "check" && total > 0) {
    console.error("Old product terms are still in display text.");
    process.exit(1);
  }
};

if (process.argv[1] && fileURLToPath(import.meta.url) === process.argv[1]) {
  await main();
}
