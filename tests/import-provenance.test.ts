import { describe, it, expect } from "vitest";
import * as fs from "fs";
import * as path from "path";

/**
 * Enforce that the test suite tests THIS working tree.
 *
 * WHY THIS EXISTS. The Python sibling's local `pytest` had never once imported
 * its own source: a src/ layout plus pytest's prepend import mode left the repo
 * root off sys.path, so `import llm_trust_guard` resolved to a stale 0.4.0 in
 * site-packages while the tree was at 0.21.8. Its suite was green, and that
 * green described a months-old package — which meant verify.sh and the pre-push
 * hook, the gates deciding whether code may be pushed, were validating code that
 * was not being pushed.
 *
 * This repository is structurally immune for one reason: its tests import
 * `../src/...` by relative path, so there is no resolver to mis-resolve. That
 * immunity was written down in docs/GATE-AUTHORING.md rule 11 as an ASSERTION —
 * and an unenforced assertion is precisely what that document condemns. One
 * vitest alias, one bare-name import, or one `npm install llm-trust-guard` into
 * this repo's own node_modules would silently reintroduce the Python fault with
 * nothing going red.
 *
 * So: this file converts the assertion into a check. It is deliberately cheap —
 * static text, no build, no network.
 */

const ROOT = process.cwd();
const TESTS = path.join(ROOT, "tests");
const PKG_NAME = JSON.parse(fs.readFileSync(path.join(ROOT, "package.json"), "utf-8")).name as string;

/** Every .ts/.mts file under tests/, recursively. */
const testFiles = (): string[] =>
  fs
    .readdirSync(TESTS, { recursive: true } as { recursive: true })
    .filter((f): f is string => typeof f === "string" && /\.(m?ts)$/.test(f))
    .map((f) => path.join(TESTS, f))
    .filter((f) => fs.statSync(f).isFile());

describe("import provenance: tests must resolve to this working tree", () => {
  it("no test imports the package by its published name", () => {
    const files = testFiles();
    // Anti-vacuity: a zero denominator here would make this gate a decoration.
    expect(files.length, "found no test files to scan — this gate examined nothing").toBeGreaterThan(0);

    const offenders: string[] = [];
    // Matches `from "llm-trust-guard"` / `require("llm-trust-guard")` and any
    // subpath of it. Relative imports (./ ../) can never match.
    const bare = new RegExp(
      String.raw`(?:from\s*|require\(\s*)["'\`]${PKG_NAME.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}(?:/[^"'\`]*)?["'\`]`
    );
    for (const f of files) {
      const src = fs.readFileSync(f, "utf-8");
      src.split("\n").forEach((line, i) => {
        // Skip comments and markdown-ish prose; only real code counts.
        const t = line.trim();
        if (t.startsWith("//") || t.startsWith("*") || t.startsWith("/*")) return;
        if (bare.test(line)) offenders.push(`${path.relative(ROOT, f)}:${i + 1}: ${t}`);
      });
    }

    expect(
      offenders,
      `These tests import "${PKG_NAME}" by name, which resolves through node_modules ` +
        `and can silently test a DIFFERENT copy than the source under review — the exact ` +
        `fault that made the Python sibling's entire local suite meaningless. Import ` +
        `"../src/..." relatively instead.\n  ${offenders.join("\n  ")}`
    ).toEqual([]);
  });

  it("the package is not installed into its own node_modules", () => {
    // A self-install is the other half of the hazard: it gives a bare-name
    // import something stale to resolve TO.
    const selfInstall = path.join(ROOT, "node_modules", PKG_NAME);
    expect(
      fs.existsSync(selfInstall),
      `${PKG_NAME} is installed inside its own node_modules (${selfInstall}). ` +
        `Any bare-name import would resolve to that copy rather than src/. Remove it.`
    ).toBe(false);
  });

  it("no module alias redirects the package name to a build output", () => {
    // A vitest/tsconfig alias is the subtle version: imports keep looking
    // relative while resolving somewhere else entirely.
    const configs = ["vitest.config.ts", "vite.config.ts", "tsconfig.json"]
      .map((f) => path.join(ROOT, f))
      .filter((f) => fs.existsSync(f));
    expect(configs.length, "no build/test config found to scan").toBeGreaterThan(0);

    const aliased = configs.filter((f) => {
      const src = fs.readFileSync(f, "utf-8");
      return new RegExp(String.raw`["'\`]${PKG_NAME}["'\`]\s*:`).test(src);
    });
    expect(
      aliased.map((f) => path.relative(ROOT, f)),
      `A config maps "${PKG_NAME}" to a path. If that path is dist/, the suite ` +
        `certifies a build artifact while appearing to test source.`
    ).toEqual([]);
  });
});
