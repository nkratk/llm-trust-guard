import { describe, it, expect } from "vitest";
import * as fs from "fs";
import * as path from "path";

/**
 * Regression guard for the ESM build.
 *
 * `dist/index.mjs` must expose NAMED exports so `import { X } from 'llm-trust-guard'`
 * works. It was previously default-only (esbuild bundling the compiled CJS could not
 * recover named exports) — fixed by building the .mjs from the TS source. Runs after
 * the build in the verify pipeline (G1 builds before G3 tests); skips if not built.
 */
const MJS = path.join(process.cwd(), "dist/index.mjs");

describe("ESM build exposes named exports", () => {
  it("dist/index.mjs has named exports, not default-only", () => {
    // NOT a silent skip. This previously did `console.log(...); return;`, which
    // reports green — a gate that examined nothing, which is the `mapfile`
    // failure in a different language. Inside verify.sh the ordering saves it
    // (G1 builds before G3 tests), but developers run `npx vitest` directly and
    // there this validated last week's build, or nothing at all.
    expect(
      fs.existsSync(MJS),
      "dist/index.mjs is not built, so this gate cannot check anything. " +
        "Run `npm run build` first. A missing artifact is a failure, not a skip."
    ).toBe(true);

    // A gate reading a BUILT artifact is betting that the artifact matches src.
    // Assert that bet instead of assuming it (rule 11, docs/GATE-AUTHORING.md).
    const distMtime = fs.statSync(MJS).mtimeMs;
    const newestSrc = fs
      .readdirSync(path.join(process.cwd(), "src"), { recursive: true } as { recursive: true })
      .filter((f): f is string => typeof f === "string" && f.endsWith(".ts"))
      .map((f) => fs.statSync(path.join(process.cwd(), "src", f)).mtimeMs)
      .reduce((a, b) => Math.max(a, b), 0);
    expect(
      distMtime >= newestSrc,
      `dist/index.mjs is OLDER than the newest src/*.ts. This gate would be ` +
        `certifying a stale build. Run \`npm run build\`.`
    ).toBe(true);

    const src = fs.readFileSync(MJS, "utf-8");
    // Must contain an esbuild named-export block, not just `export default`.
    expect(src, "no named `export {` block in dist/index.mjs").toMatch(/export\s*\{/);
    for (const name of ["InputSanitizer", "CodeExecutionGuard", "TrustGuard", "EncodingDetector"]) {
      expect(src.includes(name), `${name} not exported from dist/index.mjs`).toBe(true);
    }
  });
});
