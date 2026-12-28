/**
 * Input-length bound, shared by every guard entry point.
 *
 * WHY THIS EXISTS. GHSA-86cx-rv98-j3g4 told users the mitigation for a class of
 * super-linear regex patterns was to bound the length of text passed to the
 * guards. The library then shipped a `maxInputLength` default of 100,000 that
 * only applied to the TrustGuard facade's `userInput` path — individual guards
 * are separate public entry points and ignored it entirely, which is how the
 * reported vulnerability was reachable. This module is that promised mitigation.
 *
 * THE UNIT IS CODE POINTS, DELIBERATELY. JavaScript's `String.length` counts
 * UTF-16 code units and Python's `len()` counts code points, so a bound of 8,000
 * would admit twice as much astral-plane content in one package as the other:
 * `"😀".repeat(4000)` is 8000 by `.length` and 4000 by `len()`. The
 * invisible-Unicode threat class this library detects (tag blocks
 * U+E0000–U+E007F, variation selectors) is entirely astral-plane, so that
 * divergence would land exactly on a threat surface. Both packages count code
 * points so a configured bound means the same thing in both.
 *
 * Code points are never more numerous than UTF-16 code units, so the common case
 * costs one O(1) comparison and only an input already over the bound by the
 * cheap measure is scanned exactly.
 *
 * KNOWN SLACK: the bound is expressed in code points, but V8's regex engine
 * scans UTF-16 units. 16,000 astral code points is 32,000 scanned units, so for
 * astral-heavy input the bound is up to 2x weaker than the latency curve it was
 * derived from. Documented rather than corrected because correcting it would
 * reintroduce the cross-language divergence this unit choice exists to remove.
 */

/**
 * Which kind of content a guard inspects. The right bound differs by an order of
 * magnitude between these, and a single global default is wrong by construction:
 * real chat prompts have a p99.9 near 30k but a median of 177 (measured on
 * 10,023 WildChat prompts), whereas a retrieved document or a tool result is
 * routinely tens of thousands of characters as a matter of normal operation.
 */
export type InputSurface =
  /** Text a person typed. Tightest bound; benign distribution is well understood. */
  | "prompt"
  /** Retrieved documents, tool results, external data. Long content is normal. */
  | "document"
  /** Identifiers, tool names, roles, policy fields. Short by nature. */
  | "field";

/**
 * Defaults are PROVISIONAL and derived from two constraints, not one:
 *
 *   ceiling — above this, the bound stops serving its security purpose, taken
 *             from the measured residual-pattern curve on the slower engine
 *             (CPython: ~1s at 8k, ~4.7s at 16k, minutes at 100k);
 *   floor   — below this, real traffic is rejected, taken from the benign
 *             corpus (WildChat 10,023 prompts: >8,000 chars rejects 2.04%,
 *             >16,000 rejects 0.59%, >100,000 rejects 0.00%).
 *
 * `prompt` is set where benign rejection is negligible while latency stays
 * bounded. `document` is latency-derived only and is HONESTLY WEAKER: there is
 * no benign corpus for retrieved-document lengths, so the number trades a known
 * latency cost against an unmeasured rejection cost, and it is deliberately
 * permissive to avoid breaking normal RAG operation.
 *
 * Stated plainly: 65,536 does NOT meaningfully bound CPython before #35 lands —
 * the residual patterns extrapolate to minutes at that length. The document
 * bound is a partial mitigation at best, and that is the strongest single piece
 * of evidence that a length cap cannot substitute for removing the pattern
 * class. Operators screening long documents on CPython should set this lower
 * for their own traffic until #35 ships.
 *
 * These numbers are anchored to the residual patterns tracked in
 * nkratk/llm-trust-guard#35. When that migration removes super-linear matching,
 * the ceiling constraint disappears and these should be re-derived — probably
 * upward for `document`. Do not treat them as permanent.
 */
export const DEFAULT_INPUT_BOUNDS: Record<InputSurface, number> = {
  prompt: 16_000,
  document: 65_536,
  field: 4_096,
};

export class InputTooLongError extends Error {
  readonly code = "INPUT_TOO_LONG";
  constructor(
    readonly actual: number,
    readonly limit: number,
    readonly surface: InputSurface,
    readonly guardName: string
  ) {
    super(
      `${guardName}: input is ${actual} code points, exceeding the ${surface} bound of ${limit}. ` +
        `This is a deliberate limit, not a detection result — see GHSA-86cx-rv98-j3g4. ` +
        `Raise it with { maxInputLength: N }, or disable with { maxInputLength: Infinity } ` +
        `if you bound input length yourself.`
    );
    this.name = "InputTooLongError";
  }
}

/** Exact code-point count. */
export function codePointLength(text: string): number {
  let n = 0;
  for (let i = 0; i < text.length; i++) {
    const c = text.charCodeAt(i);
    if (c >= 0xd800 && c <= 0xdbff && i + 1 < text.length) {
      const d = text.charCodeAt(i + 1);
      if (d >= 0xdc00 && d <= 0xdfff) i++; // surrogate pair is one code point
    }
    n++;
  }
  return n;
}

/**
 * Returns the length if within bounds, throws InputTooLongError otherwise.
 *
 * REJECTS rather than truncating, and the reason is not only the partial-screening
 * objection raised in OWASP AISVS #1265. Truncation would be an
 * attacker-controlled bypass: pad the first N characters with benign text, place
 * the payload at N+1, and a limit shipped as a security mitigation becomes the
 * documented method for evading every guard in the package.
 */
export function enforceInputBound(
  text: string,
  guardName: string,
  surface: InputSurface,
  configured?: number
): number {
  const limit = configured ?? DEFAULT_INPUT_BOUNDS[surface];
  if (!Number.isFinite(limit)) return -1; // explicit opt-out
  // Fast path: fewer UTF-16 units than the limit implies fewer code points.
  if (text.length <= limit) return text.length;
  const actual = codePointLength(text);
  if (actual > limit) throw new InputTooLongError(actual, limit, surface, guardName);
  return actual;
}
