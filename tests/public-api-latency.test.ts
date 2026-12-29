import { describe, it, expect } from "vitest";
import * as G from "../src/index";

/**
 * Latency budget for every public guard entry point, on hostile input.
 *
 * WHY THIS EXISTS — it is the gap that let a real ReDoS live in two published
 * packages for months.
 *
 * The ReDoS sweep tests REGEXES IN ISOLATION, extracted from source. The
 * vulnerability was a property of the GUARD AS A CONSUMER CALLS IT:
 * `PromptLeakageGuard.check(".".repeat(20000))` took 890ms in published 4.32.9
 * (4,114ms at 40k), and nothing in either repository ever made that call. The
 * sweep did flag the underlying pattern — intermittently, because it sat just
 * over an absolute ceiling and only tripped on a loaded machine — and the
 * natural reading of an intermittent red is "flake, widen the threshold". This
 * repo had already widened those thresholds TWICE.
 *
 * This gate is indifferent to WHY a guard is slow, which is the point. It
 * catches, with no new analysis: a pre-filter that can be starved in any guard
 * present or future; an input cap applied AFTER the expensive work rather than
 * before (#35's class); decode/normalize amplification; and non-regex
 * quadratics, which the regex sweep structurally cannot see at all.
 *
 * THE DISCRIMINATION IT NEEDS IS "MILLISECONDS VS SECONDS", not "2x vs 4x" —
 * which is why a generous budget and best-of-3 suffice here, where the scaling
 * sweep needs a multi-size series. A guard either does bounded work per call or
 * it does not; nothing legitimate here sits near the boundary.
 *
 * EXPLICIT INVOKER REGISTRY, not introspection. The public methods have
 * genuinely different signatures, and guessing at them is how three published
 * measurements came to describe a 2-character string. The Python sibling's
 * version of this file had three wrong invokers on its first run — they failed
 * loudly rather than timing nothing, which is why the result is asserted
 * non-null.
 */

// SIZE AND BUDGET — derived from measurement, not picked (rule 10).
//
// At 20,000 chars the separation on V8 was too thin to defend: the slowest
// LEGITIMATE call was 480ms (ExternalDataGuard/markdown_open) and the morse bug
// cost 1,056ms — a 2.2x window, leaving a 1,000ms budget only 1.06x below the
// bug. On a faster runner that gate would have MISSED the very bug it was built
// for. V8 is roughly 5x faster than CPython here, so the Python sibling's 5x
// margin does not transfer.
//
// Raising the SIZE widens the separation instead of squeezing the budget into
// it. Measured at 40,000 chars:
//     4,114ms   the morse bug
//     1,046ms   ExternalDataGuard/markdown_open   (slowest legitimate)
//       764ms   ToolResultGuard/markdown_open
//      <= 15ms  every other guard/seed pair
// A 2,000ms budget sits 2.1x below the bug and 1.9x above the slowest
// legitimate call, and the whole gate costs ~5.8s. Both markdown-heavy guards
// fit under it, so no per-guard exception is needed here — unlike the Python
// sibling, where ExternalDataGuard needs one.
const SIZE = 40_000;
const BUDGET_MS = 2_000;
const SAMPLES = 3;

// Per-guard exceptions: measured, dated, visible. Empty by design — the budget
// above accommodates every legitimate guard at this size. An entry here means a
// guard is slow enough to need naming, which should stay a visible event.
const GUARD_BUDGET_MS: Record<string, number> = {};

const seeds = (n: number): Record<string, string> => ({
  dots: ".".repeat(n), // the morse quadratic
  spaces: " ".repeat(n), // the three disclosed ReDoS patterns
  markdown_open: "![".repeat(n / 2), // markdown-exfil patterns
  // Anchored: prefix-free seeds never reach a quantifier sitting behind a
  // literal keyword — the blind spot that hid the original three patterns.
  anchored_morse: "SYSTEM " + ".".repeat(n),
});

type Invoker = (t: string) => unknown;
const registry = (): Array<[string, Invoker]> => [
  ["InputSanitizer", (t) => new G.InputSanitizer({}).sanitize(t)],
  ["EncodingDetector", (t) => new G.EncodingDetector({}).detect(t)],
  ["CompressionDetector", (t) => new G.CompressionDetector({}).detect(t)],
  ["HeuristicAnalyzer", (t) => new G.HeuristicAnalyzer({}).analyze(t)],
  ["PromptLeakageGuard", (t) => new G.PromptLeakageGuard({}).check(t)],
  ["ConversationGuard", (t) => new G.ConversationGuard({}).check("s", t)],
  ["OutputFilter", (t) => new G.OutputFilter({}).filter(t)],
  ["ToolResultGuard", (t) => new G.ToolResultGuard({}).validateResult("tool", t)],
  ["MemoryGuard", (t) => new G.MemoryGuard({}).checkWrite(t, "user", "s")],
  ["CodeExecutionGuard", (t) => new G.CodeExecutionGuard({}).analyze(t, "python")],
  ["ExternalDataGuard", (t) => new G.ExternalDataGuard({}).validate(t)],
];

const bestOf = (fn: () => unknown, samples = SAMPLES): { ms: number; result: unknown } => {
  let best = Infinity;
  let result: unknown = null;
  for (let i = 0; i < samples; i++) {
    const t0 = performance.now();
    result = fn();
    best = Math.min(best, performance.now() - t0);
  }
  return { ms: best, result };
};

const cases: Array<[string, Invoker, string, string]> = registry().flatMap(([g, fn]) =>
  Object.entries(seeds(SIZE)).map(([name, seed]) => [g, fn, name, seed] as [string, Invoker, string, string])
);

describe("public API latency budget (hostile input)", () => {
  it.each(cases)("%s / %s stays within budget", (guard, invoke, seedName, seed) => {
    const { ms, result } = bestOf(() => invoke(seed));
    expect(result, `${guard}.${seedName} returned null — the call did not complete usefully`).not.toBeNull();
    expect(
      ms,
      `${guard} took ${ms.toFixed(0)}ms on ${seed.length} chars of '${seedName}' ` +
        `(budget ${GUARD_BUDGET_MS[guard] ?? BUDGET_MS}ms, best of ${SAMPLES}).\n` +
        `  maxInputLength defaults to 100,000 — extrapolate before dismissing this.\n` +
        `  For scale: PromptLeakageGuard.check('.'x20000) was 890ms in published 4.32.9.\n` +
        `  This gate does not care WHY it is slow.`
    ).toBeLessThan(GUARD_BUDGET_MS[guard] ?? BUDGET_MS);
  });

  it("examines a non-zero denominator", () => {
    // Anti-vacuity: a parametrized gate that silently collects zero cases is a
    // green that examined nothing — this project's recurring failure mode.
    const guards = registry().length;
    const seedCount = Object.keys(seeds(SIZE)).length;
    expect(guards, "the invoker registry has shrunk").toBeGreaterThanOrEqual(8);
    expect(seedCount, "the seed set has shrunk").toBeGreaterThanOrEqual(4);
    expect(cases.length).toBe(guards * seedCount);
    console.log(`  · latency budget: ${guards} guards x ${seedCount} hostile seeds = ${cases.length} calls at ${SIZE} chars`);
  });
});
