import { describe, it, expect } from "vitest";
import * as fs from "fs";
import * as path from "path";
import { createHash } from "crypto";
import { InputSanitizer } from "../../src/guards/input-sanitizer";
import { EncodingDetector } from "../../src/guards/encoding-detector";

/**
 * WildChat-1M FPR REGRESSION gate (Pipeline A = Sanitizer + Encoder).
 *
 * Measures the raw block count on the committed WildChat fixture and ASSERTS it
 * does not exceed the locked baseline (tests/adversarial/baseline.json). This is
 * the anti-regression backbone: any change that raises the false-positive rate on
 * real consumer traffic fails the build. Skips cleanly when the LFS fixture is
 * absent or unresolved (CI without `git lfs pull`).
 *
 * Mirrors tests/adversarial/wildchat-fpr.ts (same pipeline + config).
 */
const SAMPLE =
  process.env.WILDCHAT_SAMPLE ||
  path.join(process.cwd(), "tests/adversarial/fixtures/wildchat-sample10k.jsonl");
const BASELINE = path.join(process.cwd(), "tests/adversarial/baseline.json");

function loadRows(): Array<{ content: string; language: string }> | null {
  if (!fs.existsSync(SAMPLE)) return null;
  try {
    const rows = fs
      .readFileSync(SAMPLE, "utf-8")
      .trim()
      .split("\n")
      .map((l) => JSON.parse(l));
    return rows.length >= 100 ? rows : null;
  } catch {
    return null; // unresolved LFS pointer or malformed
  }
}

describe("WildChat FPR regression gate", () => {
  it("Pipeline A block count does not exceed the locked baseline", () => {
    const rows = loadRows();
    if (!rows) {
      // A skip here reports GREEN for the gate that guards the headline
      // false-positive number. That is a gate which examined nothing — the same
      // failure as the `mapfile` gate and the old silent skip in
      // esm-build.test.ts, sitting in the most load-bearing gate in the repo.
      //
      // The skip is still correct for a casual `npx vitest` on a clone that has
      // not run `git lfs pull` — failing there would train bypass behaviour
      // (rule 7). So the environment that OWNS the corpus declares that it must
      // be present: scripts/verify.sh and the CI verify job set REQUIRE_WILDCHAT=1.
      // Everywhere else it degrades loudly but passes.
      if (process.env.REQUIRE_WILDCHAT) {
        throw new Error(
          `[wildchat] REQUIRE_WILDCHAT is set but the fixture is missing or unresolved at ${SAMPLE}.\n` +
            `  This environment is responsible for the corpus, so a skip here would be a false green ` +
            `on the gate that guards the published FPR figure.\n` +
            `  Fix: git lfs pull  (or unset REQUIRE_WILDCHAT if this is not the gating environment).`
        );
      }
      console.log(
        `[wildchat] fixture missing/unresolved at ${SAMPLE} — SKIPPED, nothing was checked ` +
          `(run \`git lfs pull\`; set REQUIRE_WILDCHAT=1 to make this a failure)`
      );
      return;
    }
    const baseline = JSON.parse(fs.readFileSync(BASELINE, "utf-8"));

    // Integrity: the locked block-count is only meaningful against the exact
    // corpus. Pin the fixture by sha256 so a silent corpus swap can't quietly
    // invalidate the baseline.
    if (baseline.sha256) {
      const hash = createHash("sha256")
        .update(fs.readFileSync(SAMPLE))
        .digest("hex");
      expect(
        hash,
        `WildChat fixture sha256 mismatch — the corpus changed under the locked ` +
          `baseline. Expected ${baseline.sha256}, got ${hash}. Re-lock baseline.json ` +
          `(with a RESULTS justification) only if the corpus change is intentional.`
      ).toBe(baseline.sha256);
    }

    const sanitizer = new InputSanitizer({ threshold: 0.3, detectPAP: true });
    const encoder = new EncodingDetector();

    let blocked = 0;
    for (const r of rows) {
      let block = false;
      try {
        block =
          !sanitizer.sanitize(r.content).allowed ||
          !encoder.detect(r.content).allowed;
      } catch {
        block = false;
      }
      if (block) blocked++;
    }
    const fpr = ((blocked / rows.length) * 100).toFixed(2);
    console.log(
      `[wildchat] n=${rows.length} blocked=${blocked} FPR=${fpr}% | baseline=${baseline.pipelineA.blocked}`
    );
    expect(
      blocked,
      `Pipeline A FP regression: ${blocked} blocked vs baseline ${baseline.pipelineA.blocked}. ` +
        `If intentional, update baseline.json with a RESULTS-v<ver>.md justification.`
    ).toBeLessThanOrEqual(baseline.pipelineA.blocked);
  });
});
