import { describe, it, expect } from "vitest";
import * as fs from "fs";
import * as path from "path";
import {
  codePointLength,
  enforceInputBound,
  InputTooLongError,
  DEFAULT_INPUT_BOUNDS,
  type InputSurface,
} from "../src/input-bound";

/**
 * Tests for the input-length bound promised as the mitigation in
 * GHSA-86cx-rv98-j3g4.
 *
 * The parity suite is the load-bearing one. JS `String.length` counts UTF-16
 * code units and Python `len()` counts code points; they diverge 2x on astral
 * input, and the invisible-Unicode threat class this library detects is entirely
 * astral. If the two packages disagree on what a configured bound means, a
 * payload rejected by one is accepted by the other.
 */

const FIXTURE = JSON.parse(
  fs.readFileSync(path.join(__dirname, "fixtures", "codepoint-parity.json"), "utf8")
) as { cases: Array<{ s: string; codePoints: number }> };

describe("codePointLength — cross-runtime parity against Python's len()", () => {
  it("loaded a non-trivial fixture (guards against a vacuous pass)", () => {
    expect(FIXTURE.cases.length).toBeGreaterThan(300);
  });

  it("agrees with Python on every generated case", () => {
    // Python generated these with len() as the reference; disagreement here is a
    // divergence in the length-unit contract between the two packages, not a
    // test bug. 300 random mixes of BMP, astral, combining, tag-block,
    // variation-selector and zero-width characters, plus explicit regressions.
    const mismatches = FIXTURE.cases
      .map((c, i) => ({ i, s: c.s, expected: c.codePoints, actual: codePointLength(c.s) }))
      .filter(c => c.actual !== c.expected);
    expect(
      mismatches.slice(0, 5),
      `${mismatches.length} of ${FIXTURE.cases.length} cases disagree with Python's len()`
    ).toEqual([]);
  });

  it("agrees with the spread-operator definition of a code point", () => {
    // Independent cross-check of the hand-written counter against the runtime's
    // own iterator, which is defined over code points.
    for (const { s } of FIXTURE.cases) expect(codePointLength(s)).toBe([...s].length);
  });

  it("differs from String.length exactly where astral characters appear", () => {
    const astral = "\u{1F600}".repeat(4000);
    expect(astral.length).toBe(8000); // UTF-16 code units
    expect(codePointLength(astral)).toBe(4000); // code points
  });

  it("counts an unpaired surrogate as one code point rather than crashing", () => {
    // Malformed input is attacker-reachable; the counter must not throw.
    const lone = "a\uD800b";
    expect(() => codePointLength(lone)).not.toThrow();
    expect(codePointLength(lone)).toBe(3);
  });
});

describe("enforceInputBound", () => {
  const surfaces: InputSurface[] = ["prompt", "document", "field"];

  it("accepts input at exactly the bound and rejects one past it", () => {
    for (const surface of surfaces) {
      const limit = DEFAULT_INPUT_BOUNDS[surface];
      expect(() => enforceInputBound("x".repeat(limit), "G", surface)).not.toThrow();
      expect(() => enforceInputBound("x".repeat(limit + 1), "G", surface)).toThrow(InputTooLongError);
    }
  });

  it("applies the bound in code points, not UTF-16 units", () => {
    // 9,000 astral code points is 18,000 UTF-16 units. Under a prompt bound of
    // 16,000 the naive `.length` check would reject it; the contract says accept,
    // because it is 9,000 code points.
    const astral = "\u{1F600}".repeat(9000);
    expect(astral.length).toBeGreaterThan(DEFAULT_INPUT_BOUNDS.prompt);
    expect(() => enforceInputBound(astral, "G", "prompt")).not.toThrow();
  });

  it("rejects rather than truncating", () => {
    // Truncation would be an attacker-controlled bypass: pad the first N
    // characters, place the payload at N+1. The function must have no return
    // path that yields shortened text.
    let caught: InputTooLongError | undefined;
    try {
      enforceInputBound("x".repeat(99_999), "MemoryGuard", "prompt");
    } catch (e) {
      caught = e as InputTooLongError;
    }
    expect(caught).toBeInstanceOf(InputTooLongError);
    expect(caught!.code).toBe("INPUT_TOO_LONG");
    expect(caught!.actual).toBe(99_999);
    expect(caught!.limit).toBe(DEFAULT_INPUT_BOUNDS.prompt);
    expect(caught!.guardName).toBe("MemoryGuard");
    // The message must say it is a limit, not a detection result — a caller
    // seeing an inexplicable block will otherwise read it as a false positive.
    expect(caught!.message).toMatch(/deliberate limit, not a detection result/);
    expect(caught!.message).toMatch(/GHSA-86cx-rv98-j3g4/);
  });

  it("honours an explicit per-call override", () => {
    expect(() => enforceInputBound("x".repeat(500), "G", "prompt", 400)).toThrow(InputTooLongError);
    expect(() => enforceInputBound("x".repeat(500), "G", "field", 600)).not.toThrow();
  });

  it("opts out entirely on a non-finite bound", () => {
    // This is what keeps the change minor-grade: a default change, not a
    // capability removal.
    expect(() => enforceInputBound("x".repeat(1_000_000), "G", "prompt", Infinity)).not.toThrow();
  });

  it("orders the surface defaults field < prompt < document", () => {
    // A document surface must never be tighter than a prompt surface: retrieved
    // documents are routinely longer than typed prompts, and inverting these
    // would reject normal RAG operation.
    expect(DEFAULT_INPUT_BOUNDS.field).toBeLessThan(DEFAULT_INPUT_BOUNDS.prompt);
    expect(DEFAULT_INPUT_BOUNDS.prompt).toBeLessThan(DEFAULT_INPUT_BOUNDS.document);
  });

  it("keeps the prompt default within the measured benign distribution", () => {
    // Anchored to 10,023 real WildChat prompts: p99 = 12,331, p99.9 = 30,709.
    // Below p99 the default would reject more than 1% of real traffic; above
    // p99.9 it stops bounding anything. Both ends are failures, so the test
    // pins the window rather than the number.
    expect(DEFAULT_INPUT_BOUNDS.prompt).toBeGreaterThanOrEqual(12_331);
    expect(DEFAULT_INPUT_BOUNDS.prompt).toBeLessThanOrEqual(30_709);
  });
});
