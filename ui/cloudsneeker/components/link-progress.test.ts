import { describe, expect, it } from "vitest";

import { startsNavigation } from "./link-progress";

const click = (overrides = {}) => ({
  button: 0,
  metaKey: false,
  ctrlKey: false,
  shiftKey: false,
  altKey: false,
  defaultPrevented: false,
  ...overrides,
});
const anchor = (href: string, target = "", attrs: string[] = []) => ({
  href,
  target,
  hasAttribute: (name: string) => attrs.includes(name),
});
const here = new URL("https://app.test/findings?page=1");

describe("startsNavigation", () => {
  it("starts on a plain click to another page or query", () => {
    expect(startsNavigation(click(), anchor("/scans"), here)).toBe(true);
    expect(startsNavigation(click(), anchor("/findings?page=2"), here)).toBe(
      true,
    );
  });

  it("ignores same page, new tabs, modifiers, downloads and other sites", () => {
    expect(startsNavigation(click(), anchor("/findings?page=1"), here)).toBe(
      false,
    );
    expect(
      startsNavigation(click({ metaKey: true }), anchor("/scans"), here),
    ).toBe(false);
    expect(startsNavigation(click(), anchor("/scans", "_blank"), here)).toBe(
      false,
    );
    expect(
      startsNavigation(click(), anchor("/r.csv", "", ["download"]), here),
    ).toBe(false);
    expect(
      startsNavigation(click(), anchor("https://example.com/"), here),
    ).toBe(false);
    expect(
      startsNavigation(click({ defaultPrevented: true }), anchor("/s"), here),
    ).toBe(false);
  });
});
