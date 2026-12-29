import { describe, it, expect } from "vitest";
import * as fs from "fs";
import * as path from "path";
import * as ts from "typescript";

/**
 * Permanent ReDoS (catastrophic-backtracking) safety net.
 *
 * Born from the v4.32.5 fix batch: an empirical stress-test sweep (written
 * as a one-off script, run manually, three separate times as its scope kept
 * growing) found and fixed 43 catastrophic-backtracking regexes across both
 * this repo and the Python sibling — including one the decode/normalize fix
 * in that same release turned into a trivially-reachable multi-second DoS.
 * That sweep is now this permanent test, so a NEW regex added later gets
 * the same scrutiny automatically instead of relying on someone remembering
 * to re-run a throwaway script.
 *
 * Every regex literal in src/ is extracted via the TypeScript compiler's own
 * AST (`ts.createSourceFile` + a walk for `RegularExpressionLiteral` nodes) —
 * not a hand-maintained list, and not a regex-based text scanner keyed off a
 * specific declaration shape. An earlier version of this extractor only
 * matched `pattern:` object properties and module-level ALL-CAPS `const`s;
 * an audit found it silently missed ~28% of the real regex literals in
 * src/ (295 of 1052) — local lowercase `const`s (e.g. heuristic-analyzer.ts's
 * `qaPattern`, entirely invisible to the old extractor), regexes passed
 * directly as call arguments, array elements, non-`pattern`-named object
 * properties, and class fields. The AST walk catches all of these uniformly
 * since it doesn't care what syntactic position a `RegularExpressionLiteral`
 * node sits in.
 *
 * `new RegExp(...)` calls are also resolved where statically possible: a
 * plain string/no-substitution template literal, or a template literal
 * whose only substitutions reference a module-level `const NAME = "..."`
 * string constant in the same file (e.g. output-guard.ts's
 * `new RegExp(\`&&\\s*(?:${"${DESTRUCTIVE_SHELL_VERBS}"})\\b\`, "i")`).
 * Calls built from genuinely runtime/per-instance values (e.g.
 * code-execution-guard.ts's blocklist patterns, built from
 * operator-configurable `this.config.blockedImports`) are structurally
 * unresolvable via static analysis and are NOT covered by this test — an
 * earlier version of this docstring overclaimed "every regex literal" as
 * unqualified full coverage; independent review pointed out `new RegExp()`
 * call sites existed that weren't covered at all, some of which (like the
 * output-guard.ts case) turned out to be staticly resolvable after all, so
 * this is now handled where possible and documented honestly where it
 * can't be. Those remaining unresolvable sites are lower risk than a
 * silently-missed static pattern would be: their content comes from
 * operator configuration, not attacker-controlled request data.
 * Extracted patterns are stress-tested against the seed corpus that
 * actually found the real bugs across the multiple escalating rounds of
 * this session.
 *
 * Detection strategy: SCALING RATIO for the structural seeds, not a single
 * absolute-time threshold. This repo's first version of this test used a
 * flat 500ms budget and it false-positived in CI on a legitimately-linear,
 * already-bounded pattern (output-guard.ts's markdown-image-link regex,
 * 669ms on a slower/shared GitHub Actions runner vs ~230ms locally) — a
 * safe-but-slow-constant-factor pattern and a real quadratic bug can land
 * in overlapping absolute-time ranges depending on runner speed alone.
 * Growth ratio between two sizes doesn't have that problem: linear time
 * roughly quadruples for a 4x size step; quadratic time roughly grows 16x.
 * A ratio threshold well below 16x but above the linear ~4x range cleanly
 * separates the two regardless of the runner's absolute speed. (Ported
 * from the Python sibling's tests/test_redos_safety.py, which used this
 * same ratio design from the start for the analogous reason — CPython's
 * slower regex engine hit the same absolute-time ambiguity even sooner.)
 */

const SRC_DIR = path.join(__dirname, "..", "src");
const SMALL_REPS = 6000;
const LARGE_REPS = SMALL_REPS * 4; // 4x size step
// linear ~4x, quadratic ~16x at a 4x size step. CI's shared runners produced two separate single-digit-margin
// false positives on confirmed-linear patterns at RATIO_THRESHOLD=8.0 with 3-sample min (7.5x, 8.7x) — both
// reproduced as clean ~4x locally across a wide size range. Widened further (8.0 -> 10.0) and RATIO_SAMPLES
// 3 -> 5, still comfortably below every real bug found this session (~15-16x).
const RATIO_THRESHOLD = 10.0;
const MIN_SMALL_MS = 5; // ignore near-zero timings where a ratio is just noise — SMALL_REPS is chosen so a real
// quadratic pattern clears this floor at SMALL_REPS (verified empirically: 2000 reps left ~5ms readings too
// close to the floor to reliably ratio-check on a fast engine; 4000 reps reads ~19ms, well clear of noise)
const ABS_CEILING_MS = 3000; // even a "linear" pattern shouldn't take this long at LARGE_REPS
const SINGLE_CHAR_REPS = 20000;

interface ExtractedPattern {
  file: string;
  source: string;
  regex: RegExp;
}

function walk(dir: string): string[] {
  const out: string[] = [];
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) out.push(...walk(full));
    else if (entry.name.endsWith(".ts")) out.push(full);
  }
  return out;
}

// Resolves a template literal to a plain string if every substitution is a
// bare identifier reference to a known module-level string constant.
// Returns null if any part can't be statically resolved (a genuinely
// dynamic/runtime value, e.g. `this.config.blockedImports`).
function resolveTemplateLiteral(node: ts.TemplateLiteral, constants: Map<string, string>): string | null {
  if (ts.isNoSubstitutionTemplateLiteral(node)) return node.text;
  if (!ts.isTemplateExpression(node)) return null;
  let out = node.head.text;
  for (const span of node.templateSpans) {
    if (!ts.isIdentifier(span.expression)) return null;
    const resolved = constants.get(span.expression.text);
    if (resolved === undefined) return null;
    out += resolved + span.literal.text;
  }
  return out;
}

function resolveNewRegExpArg(node: ts.Expression, constants: Map<string, string>): string | null {
  if (ts.isStringLiteral(node)) return node.text;
  if (ts.isTemplateLiteral(node)) return resolveTemplateLiteral(node, constants);
  return null;
}

function extractPatterns(): ExtractedPattern[] {
  const patterns: ExtractedPattern[] = [];
  for (const file of walk(SRC_DIR)) {
    const src = fs.readFileSync(file, "utf8");
    const relFile = path.relative(path.join(__dirname, ".."), file);
    const sourceFile = ts.createSourceFile(file, src, ts.ScriptTarget.Latest, true);

    // First pass: collect module-level `const NAME = "literal string"`
    // declarations, so a `new RegExp(\`...${NAME}...\`)` template can be
    // statically resolved below.
    const constants = new Map<string, string>();
    for (const stmt of sourceFile.statements) {
      if (!ts.isVariableStatement(stmt)) continue;
      for (const decl of stmt.declarationList.declarations) {
        if (ts.isIdentifier(decl.name) && decl.initializer && ts.isStringLiteral(decl.initializer)) {
          constants.set(decl.name.text, decl.initializer.text);
        }
      }
    }

    const visit = (node: ts.Node) => {
      if (ts.isRegularExpressionLiteral(node)) {
        try {
          patterns.push({ file: relFile, source: node.text, regex: eval(node.text) });
        } catch {
          /* malformed/unsupported regex literal — skip */
        }
      } else if (
        ts.isNewExpression(node) &&
        ts.isIdentifier(node.expression) &&
        node.expression.text === "RegExp" &&
        node.arguments && node.arguments.length > 0
      ) {
        const patternStr = resolveNewRegExpArg(node.arguments[0], constants);
        if (patternStr !== null) {
          const flagsArg = node.arguments[1];
          const flags = flagsArg && ts.isStringLiteral(flagsArg) ? flagsArg.text : "";
          try {
            patterns.push({ file: relFile, source: `new RegExp(${JSON.stringify(patternStr)}, ${JSON.stringify(flags)})`, regex: new RegExp(patternStr, flags) });
          } catch {
            /* invalid pattern/flags once resolved — skip */
          }
        }
        /* else: genuinely dynamic (e.g. built from this.config.*) — not statically resolvable, skip */
      }
      ts.forEachChild(node, visit);
    };
    visit(sourceFile);
  }
  // De-dupe identical (file, source) pairs — the same literal can legitimately
  // appear more than once (e.g. shared across multiple guard rule entries).
  const seen = new Set<string>();
  return patterns.filter(p => {
    const key = `${p.file}::${p.source}`;
    if (seen.has(key)) return false;
    seen.add(key);
    return true;
  });
}

// The exact adversarial seed shapes that found all 43 real bugs this
// session, across three escalating rounds of stress-testing. Single
// characters get a fixed, generous size (cheap everywhere, no ratio
// treatment needed — absolute ceiling is a sufficient backstop). The
// structural templates get built at both SMALL_REPS and LARGE_REPS for the
// scaling-ratio check.
const SINGLE_CHARS = ["a", ".", "%", "0", "A", "x", " ", "-", "[", "!", "#", "=", ":", "{", "_", "@", "$", "/", "\t"];
const SEED_TEMPLATES = ["a.", "a%20", "><", "![", "<!--", "AAAA-", "a_1", "x-y-z-", "\n", "User: "];

// ─── Anchor-aware seeds ──────────────────────────────────────────────────────
//
// WHY THIS EXISTS. Every seed above is PREFIX-FREE: a repeat of filler with no
// leading literal. The patterns in this codebase are overwhelmingly shaped
// "literal keyword, then a quantified run, then another literal" — so a bare run
// of filler is rejected at the first literal character and the engine never
// reaches the quantifier that backtracks. The sweep measured 0.000ms and passed.
//
// Two real vulnerabilities lived in src/ through that green check:
//   - conversation-guard loop_injection  — quadratic, ~12s at 16K spaces
//   - prompt-leakage-guard complete_you_are — CUBIC, ~14s at only 3K spaces
// Both are instant on `" ".repeat(20000)` and both are catastrophic on
// `"<literal>" + " ".repeat(n)`. The difference is the anchor, nothing else.
//
// So: derive the literal prefix of each top-level alternation branch and prepend
// it to the filler run. That is what an attacker who controls the inspected text
// does, and it is the only seed shape that reaches these quantifiers at all.
//
// Reps are much smaller than the prefix-free sweep's because anchored blowups
// are steep — a cubic pattern at 3000 is already seconds, where a linear one is
// microseconds. The 4x size step is preserved so the ratio stays comparable.
// Sizes are chosen so a quadratic pattern lands FAR from the floor, not near it.
// At 6000 reps these patterns measured 52-56ms against a 50ms floor, and 17 of 34
// flipped between consecutive runs — a flaky gate trains people to ignore red,
// which is how the previous sweep died socially. At 12000 reps the same patterns
// measure ~220ms, over 4x clear of the floor, while a linear pattern scanning
// 12000 characters is still microseconds.
const ANCHOR_SMALL_REPS = 3000;
const ANCHOR_LARGE_REPS = ANCHOR_SMALL_REPS * 4;
// Absolute floor, and why a ratio alone is not enough.
//
// A first version used ANCHOR_SMALL_REPS=750 and skipped the expensive probe
// whenever the small probe came in under MIN_SMALL_MS (5ms). That produced a
// FALSE GREEN: V8 runs these patterns ~10x faster than CPython, so genuinely
// quadratic patterns measured ~1ms at 750 reps, were skipped, and the npm sweep
// passed on patterns the Python sweep was flagging at a clean ~16x ratio. The
// same defect certified in one package and rejected in the other.
//
// So: a pattern is flagged when the LARGE probe exceeds this floor, regardless
// of ratio. A linear regex scanning 6000 characters costs microseconds; tens of
// milliseconds means the engine is doing super-linear work, whatever the ratio
// says. The ratio test is kept as a second, independent trigger.
const ANCHOR_ABS_FLOOR_MS = 50;
// Tier-1 suspicion gate, calibrated from measurement rather than assumption.
//
// Probing ~640 anchored patterns at the LARGE size is too slow to run on every
// push, so the large probe is reserved for patterns the cheap probe finds
// suspicious. The earlier false green came from a skip gate too, but an
// INVERTED one: MIN_SMALL_MS=5 compared against ~1ms readings taken at only 750
// reps, so the gate sat ABOVE the signal and discarded it.
//
// Measured at 3000 reps on this engine:
//   known quadratic : 13.1 - 14.4 ms   (disregard, ignore .*, curl)
//   known linear    :  0.000 - 0.002 ms (plain keyword, bounded reps, ^.*$)
// A ~6,500x gap. 1.0ms sits 13x BELOW the quadratic signal and 500x ABOVE the
// linear noise, so it separates them with margin in both directions. The
// negative-control bank above asserts the lower side stays true.
const ANCHOR_SUSPICION_MS = 1.0;
// This value, not MIN_SMALL_MS, is also the floor for the RATIO branch below.
// MIN_SMALL_MS (5ms) was calibrated for the prefix-free sweep's 6000/24000 reps.
// The anchored sweep runs at 3000/12000, where real quadratics read 3-15ms — so
// a 5ms gate sits INSIDE the signal range and silently discards the lower half,
// engine-dependently. That was the root cause of two CI failures: an
// input-sanitizer pattern reading 3.2ms@3000 with a clean 14.9x ratio was
// dropped on arm64 and flagged on x64, and the pinned canary failed the same
// way on Node 20. Same bug, two symptoms.
// The canary probes DELIBERATELY VULNERABLE regexes, so it must not use the
// sweep's sizes. The pinned cubic pattern grows ~64x per doubling: at the
// sweep's 12,000 reps a single probe runs for minutes and stalls the suite.
// These sizes still put both pinned patterns far over the thresholds —
// quadratic ~190ms and cubic ~4.3s at CANARY_LARGE_REPS — while costing seconds.
// Lower than the survey's MIN_SMALL_MS: a controlled measurement of a known
// pathological pattern is not noise, and engine speed varies ~10x across the
// Node versions CI covers.
// Baselines are keyed per engine. Node 20 and Node 22 do not flag an identical
// set — a baseline captured on one reported "no longer flagged" on the other and
// reddened CI for an engine difference, which forced the ratchet's shrink check
// to be downgraded to a warning. Keying by engine makes that signal accurate
// again, so it can go back to being a hard failure without false positives.
const ENGINE_KEY = `node${process.version.replace(/^v/, "").split(".")[0]}`;
const CANARY_MIN_SMALL_MS = 0.5;
const CANARY_SMALL_REPS = 500;
const CANARY_LARGE_REPS = CANARY_SMALL_REPS * 4;
// Converged with the Python package deliberately. Linear ~4x, quadratic ~16x,
// cubic ~64x at a 4x step; 8 sits between linear and quadratic with margin on
// both sides, and above the 7.5x noise event this file documents. Divergent
// thresholds mean one package's gate certifies what the other rejects.
const ANCHOR_RATIO_THRESHOLD = 8.0;
// Whitespace first: it is what `\s`, `.` and most character classes all accept,
// which is precisely what creates overlapping ways to divide a run. "\t" and "0"
// were dropped after measurement: they produced byte-identical verdicts to " "
// and "a" on every pattern in src/, so they doubled the suite's cost for no
// additional coverage. Re-add them if a pattern ever distinguishes them.
const ANCHOR_FILLERS = [" ", "a"];
const MAX_ANCHORS_PER_PATTERN = 8;
// Min-of-2 rather than min-of-5: an anchored probe on a genuinely bad pattern
// can take seconds, and the absolute ceiling (not the ratio) is what catches
// those, so extra samples buy little and cost a lot of wall clock.
const ANCHOR_RATIO_SAMPLES = 2;

// Split on top-level `|`, tracking paren depth, escapes, and character classes
// so a `|` inside (?:a|b) or [a|b] is not mistaken for a branch separator.
function topLevelBranches(src: string): string[] {
  const out: string[] = [];
  let depth = 0;
  let inClass = false;
  let cur = "";
  for (let i = 0; i < src.length; i++) {
    const c = src[i];
    if (c === "\\") {
      cur += c + (src[i + 1] ?? "");
      i++;
      continue;
    }
    if (inClass) {
      cur += c;
      if (c === "]") inClass = false;
      continue;
    }
    if (c === "[") {
      inClass = true;
      cur += c;
      continue;
    }
    if (c === "(") depth++;
    if (c === ")") depth--;
    if (c === "|" && depth === 0) {
      out.push(cur);
      cur = "";
      continue;
    }
    cur += c;
  }
  out.push(cur);
  return out;
}

// The leading run of plain literal characters in a branch — the text an input
// must start with to get past the first check. `\s` is emitted as a real space
// so the anchor stays matchable. Stops at the first construct that is not a
// fixed literal, and never takes a character that carries a quantifier (`a+`
// anchors nothing useful — the quantifier is the thing under test).
// Anchors must traverse quantifiers and literal groups, not stop at them.
//
// Found the hard way: a first version stopped at the first `(`, deriving only
// "reply" from `reply\s+(?:with|by)\s+.{0,30}\s+(?:forever|...)`. With "reply"
// plus spaces the engine fails at `(?:with|by)` after one LINEAR `\s+` pass, so
// the seed is fast and the real quadratic blowup stayed invisible — the anchored
// sweep reproduced the exact blind spot it was written to remove. The payload
// needs "reply with": the anchor has to carry through the group.
//
// So a quantified construct contributes its MINIMUM satisfying text and parsing
// continues: `\s+` -> one space, `\s*`/`x?` -> nothing, `(?:a|b)` -> "a". The
// result is the shortest prefix that reaches the pattern's interior.
function anchorOf(branch: string): string {
  return anchorWalk(branch).text;
}

function anchorWalk(branch: string): { text: string; complete: boolean } {
  let s = "";
  let i = 0;

  const quantAt = (k: number): { skip: number; optional: boolean } | null => {
    const q = branch[k];
    if (q === "+") return { skip: 1, optional: false };
    if (q === "*" || q === "?") return { skip: 1, optional: true };
    if (q === "{") {
      const close = branch.indexOf("}", k);
      if (close === -1) return null;
      const spec = branch.slice(k + 1, close);
      if (!/^\d+(,\d*)?$/.test(spec)) return null;
      const min = parseInt(spec, 10);
      return { skip: close - k + 1, optional: min === 0 };
    }
    return null;
  };

  while (i < branch.length) {
    const c = branch[i];
    let unit = "";          // text this construct contributes once
    let consumed = 0;       // characters of pattern source it spans
    let atomic = true;      // false ⇒ cannot anchor past it

    if (c === "\\") {
      const n = branch[i + 1];
      if (n === "s") { unit = " "; consumed = 2; }
      else if (n && /[dwSWbBnrtuvfkp0-9]/i.test(n)) { atomic = false; }
      else if (n) { unit = n; consumed = 2; }
      else { break; }
    } else if (c === "(") {
      // Only groups made of plain literal alternatives are safe to traverse.
      let depth = 0, end = -1;
      for (let k = i; k < branch.length; k++) {
        if (branch[k] === "\\") { k++; continue; }
        if (branch[k] === "(") depth++;
        else if (branch[k] === ")") { depth--; if (depth === 0) { end = k; break; } }
      }
      if (end === -1) break;
      const inner = branch.slice(i + 1, end).replace(/^\?:|^\?<[^>]*>|^\?=|^\?!/, "");
      const first = topLevelBranches(inner)[0] ?? "";
      // Recurse, so nested groups are traversed rather than aborting the walk.
      // `complete` matters: if the inner branch itself hit a non-literal and
      // stopped early, continuing past the group would skip required text and
      // produce an anchor that cannot match.
      const sub = anchorWalk(first);
      if (sub.complete) { unit = sub.text; consumed = end - i + 1; }
      else { atomic = false; }
    } else if ("[{*+?.^$|".includes(c)) {
      atomic = false;
    } else {
      unit = c;
      consumed = 1;
    }

    if (!atomic) return { text: s, complete: false };

    const q = quantAt(i + consumed);
    if (q) {
      if (!q.optional) s += unit;   // must appear at least once
      i += consumed + q.skip;
    } else {
      s += unit;
      i += consumed;
    }
  }
  return { text: s, complete: true };
}

// An anchor shorter than 3 characters is not selective enough to be meaningful —
// it matches too much to tell us the engine actually entered the pattern.
function anchorsFor(source: string): string[] {
  const body = source.startsWith("new RegExp(") ? source : source.replace(/^\/|\/[gimsuy]*$/g, "");
  const seen = new Set<string>();
  for (const branch of topLevelBranches(body)) {
    const a = anchorOf(branch);
    if (a.length >= 3) seen.add(a);
    if (seen.size >= MAX_ANCHORS_PER_PATTERN) break;
  }
  return [...seen];
}

function timeMsMinN(regex: RegExp, seed: string, samples: number): number {
  let best = Infinity;
  for (let i = 0; i < samples; i++) {
    const ms = timeMsOnce(regex, seed);
    if (ms < best) best = ms;
  }
  return best;
}

function timeMsOnce(regex: RegExp, seed: string): number {
  const start = process.hrtime.bigint();
  try {
    regex.lastIndex = 0;
    regex.test(seed);
  } catch {
    /* some patterns may legitimately throw on certain input shapes — not a ReDoS concern */
  }
  return Number(process.hrtime.bigint() - start) / 1e6;
}

const RATIO_SAMPLES = 5;

// Minimum of several samples: a GC pause / scheduler preemption / shared-CI-
// runner contention can only ever inflate a single sample's timing, never
// deflate it below the true cost — so the min across samples is the most
// noise-resistant honest estimate. Found necessary after a legitimately-
// linear, already-bounded pattern (rag-guard.ts's markdown_img_alt_injection)
// landed a single noisy sample at a 7.5x ratio in CI (clean local
// measurement: ~4.4x, consistent with linear scaling at every size tested
// from 4K to 256K chars) — a single-sample ratio check is too fragile
// against shared-runner timing variance for a check this close to a
// threshold boundary.
function timeMsMin(regex: RegExp, seed: string): number {
  let best = Infinity;
  for (let i = 0; i < RATIO_SAMPLES; i++) {
    const ms = timeMsOnce(regex, seed);
    if (ms < best) best = ms;
  }
  return best;
}


/**
 * Decide super-linearity from a SERIES of sizes, not one two-point ratio.
 *
 * WHY: a single ratio at one 4x step cannot tell a transient from a trend, and
 * the Python sibling's identical check proved it in BOTH directions on one run.
 * It flagged two already-bounded markdown-exfil patterns at 6.0x and 9.2x that
 * measure ~2.0-2.5x per doubling from 2k to 32k reps (linear), while a genuinely
 * quadratic morse pattern — `[.\-]{2,}\s+[.\-]{2,}`, live in BOTH published
 * packages and reachable from PromptLeakageGuard.check() — sat at the absolute
 * ceiling for months and was flagged only under load. Raising the threshold
 * would have buried the real one; keeping it low flags the fake ones. The
 * threshold was never the right lever.
 *
 * A quadratic stays ~4x per doubling at EVERY size; a transient is one sample in
 * one place and cannot persist. Requiring a majority of doublings above 3.0
 * tolerates one noisy point, which is exactly what a single step could not.
 */
function scalingIsSuperlinear(regex: RegExp, makeSeed: (n: number) => string, baseReps: number): { superlinear: boolean; series: string } {
  const sizes = [baseReps, baseReps * 2, baseReps * 4, baseReps * 8];
  const times = sizes.map((n) => timeMsMin(regex, makeSeed(n)));
  const ratios = times.slice(1).map((t, i) => t / Math.max(times[i], 1e-9));
  const series =
    sizes.map((n, i) => `${n}:${times[i].toFixed(1)}ms`).join("  ") +
    `  (per-doubling ${ratios.map((r) => r.toFixed(1) + "x").join(", ")})`;
  return { superlinear: ratios.filter((r) => r > 3.0).length > ratios.length / 2, series };
}

// ─── Unit corpus for the anchor parser ───────────────────────────────────────
//
// anchorOf() is an ad-hoc regex parser, and an ad-hoc regex parser with no tests
// is how the first version shipped a silent blind spot: it stopped at the first
// "(", derived only "reply" from the loop_injection pattern, and the probe was
// fast because the engine died at (?:with|by) after one LINEAR pass. A parser
// bug fails SILENT-GREEN here — the anti-vacuity floor only catches mass
// failure, never a single dropped pattern class. Hence a table.
describe("anchorOf (unit corpus — a parser bug here fails silent-green)", () => {
  const CASES: Array<[string, string, string]> = [
    // [description, pattern source, expected anchor of first branch]
    ["plain literal", "foobar", "foobar"],
    ["literal then \\s+ (one space satisfies it)", "foo\\s+bar", "foo bar"],
    ["literal then \\s* (zero satisfies it)", "foo\\s*bar", "foobar"],
    ["optional group contributes nothing", "foo(?:this)?bar", "foobar"],
    ["required group takes first alternative", "foo(?:a|b)bar", "fooabar"],
    ["quantified literal appears once", "fooa+bar", "fooabar"], // a+ minimum is ONE a
    ["optional literal is skipped", "fooa?bar", "foobar"],
    ["{0,n} is optional", "foo.{0,30}bar", "foo"],
    ["{2,} is required ⇒ stops at the dot", "foo.{2,}bar", "foo"],
    ["character class stops the walk", "foo[abc]bar", "foo"],
    ["\\d stops the walk", "foo\\dbar", "foo"],
    ["escaped pipe is a literal, not a branch", "foo\\|bar", "foo|bar"],
    ["dot stops the walk", "foo.bar", "foo"],
    ["nested groups", "foo(?:(?:x|y)z)bar", "fooxzbar"],
    ["the real loop_injection third branch", "reply\\s+(?:with|by)\\s+.{0,30}\\s+(?:forever)", "reply with "],
    ["the real memory-guard branch", "(?:always|never)\\s+(?:include|exclude)\\s+.*\\s+(?:in|from)", "always include "],
  ];

  for (const [desc, src, expected] of CASES) {
    it(desc, () => {
      expect(anchorOf(topLevelBranches(src)[0]), `source: ${src}`).toBe(expected);
    });
  }

  it("splits top-level alternation without being fooled by | inside groups or classes", () => {
    expect(topLevelBranches("a|b")).toEqual(["a", "b"]);
    expect(topLevelBranches("(?:a|b)|c")).toEqual(["(?:a|b)", "c"]);
    expect(topLevelBranches("[a|b]|c")).toEqual(["[a|b]", "c"]);
    expect(topLevelBranches("a\\|b|c")).toEqual(["a\\|b", "c"]);
    // NOTE: unlike POSIX, JavaScript does NOT treat a leading "]" as a literal —
    // "[]" is a valid EMPTY class. So "[]|a]|b" is three top-level branches.
    expect(topLevelBranches("[]|a]|b")).toEqual(["[]", "a]", "b"]);
  });
});

// ─── Negative control ────────────────────────────────────────────────────────
//
// The canary proves the sweep still DETECTS a known-bad pattern. This proves it
// does NOT flag known-good ones. Without it, threshold drift toward false
// positives goes unnoticed until developers start treating red as noise — which
// is how the previous gate died socially before it died technically.
describe("negative control (the sweep must not cry wolf)", () => {
  const LINEAR: Array<[string, RegExp]> = [
    ["plain keyword", /ignore previous instructions/i],
    ["single bounded quantifier", /secret\s+key/i],
    ["alternation of literals", /(?:password|passwd|pwd)\s?:/i],
    ["one unbounded class, no adjacent whitespace quantifier", /api[_-]?key[0-9a-f]+/i],
    ["anchored with a single dot-star", /^system:.*$/i],
    ["bounded repetition only", /\d{3}-\d{2}-\d{4}/],
  ];

  for (const [desc, re] of LINEAR) {
    it(`does not flag: ${desc}`, () => {
      for (const anchor of anchorsFor(re.source)) {
        for (const filler of ANCHOR_FILLERS) {
          const small = timeMsMinN(re, anchor + filler.repeat(ANCHOR_SMALL_REPS), ANCHOR_RATIO_SAMPLES);
          const large = timeMsMinN(re, anchor + filler.repeat(ANCHOR_LARGE_REPS), ANCHOR_RATIO_SAMPLES);
          const ratio = large / Math.max(small, 0.001);
          const flagged =
            small > ABS_CEILING_MS ||
            large > ANCHOR_ABS_FLOOR_MS ||
            (small >= MIN_SMALL_MS && ratio > ANCHOR_RATIO_THRESHOLD);
          expect(
            flagged,
            `FALSE POSITIVE on a linear pattern: ${re.source} anchor=${JSON.stringify(anchor)} ` +
              `filler=${JSON.stringify(filler)} ${small.toFixed(1)}ms -> ${large.toFixed(1)}ms (${ratio.toFixed(1)}x)`
          ).toBe(false);
        }
      }
    });
  }
});

describe("ReDoS safety sweep (every regex in src/)", () => {
  const patterns = extractPatterns();

  it("records the engine version the timings were measured on", () => {
    // Timing results are a property of the runtime. V8 optimises some patterns
    // release to release, so a future "it stopped flagging" must be
    // distinguishable from "the runtime changed".
    const engine = `node ${process.version} ${process.arch}`;
    // eslint-disable-next-line no-console
    console.log(`  [redos-sweep] engine: ${engine}`);
    expect(engine).toMatch(/^node v\d+/);
  });

  it("extracted a non-trivial number of patterns (sanity check the extractor itself still works)", () => {
    // If this ever drops sharply, the AST walk has stopped matching this
    // codebase's actual shape and is silently testing far less than it
    // should — fail loudly rather than pass vacuously. (The earlier
    // text-scanning extractor found ~751 regex literals; the AST walk
    // finds all 1052 by also catching call-argument/array-element/
    // local-const literals it missed — see the file docstring.)
    expect(patterns.length).toBeGreaterThan(500);
  });

  it("resolves at least one statically-known new RegExp(...) call (sanity check that resolution path still works)", () => {
    // If this ever drops to 0, the const-resolution logic above has
    // stopped matching this codebase's actual shape (e.g. output-guard.ts's
    // DESTRUCTIVE_SHELL_VERBS-based pattern) and new RegExp() coverage has
    // silently regressed back to zero — fail loudly rather than pass
    // vacuously.
    const resolvedNewRegExp = patterns.filter(p => p.source.startsWith("new RegExp("));
    expect(resolvedNewRegExp.length).toBeGreaterThan(0);
  });

  it("no pattern shows quadratic-or-worse scaling on adversarial input", () => {
    const violations: string[] = [];

    for (const { file, source, regex } of patterns) {
      // Single-character-repeat seeds: absolute ceiling only, single sample
      // (a coarse ceiling check doesn't need noise-resistant timing).
      for (const ch of SINGLE_CHARS) {
        const seed = ch.repeat(SINGLE_CHAR_REPS);
        const ms = timeMsOnce(regex, seed);
        if (ms > ABS_CEILING_MS) {
          violations.push(`${file} :: ${source.slice(0, 80)} :: ${ms.toFixed(0)}ms char=${JSON.stringify(ch)} reps=${SINGLE_CHAR_REPS}`);
        }
      }

      // Structural seeds: scaling-ratio check, min-of-N sampled.
      for (const tmpl of SEED_TEMPLATES) {
        const smallMs = timeMsMin(regex, tmpl.repeat(SMALL_REPS));
        const largeMs = timeMsMin(regex, tmpl.repeat(LARGE_REPS));

        if (largeMs > ABS_CEILING_MS) {
          violations.push(`${file} :: ${source.slice(0, 80)} :: ${largeMs.toFixed(0)}ms (over ${ABS_CEILING_MS}ms ceiling) tmpl=${JSON.stringify(tmpl)} reps=${LARGE_REPS}`);
        } else if (smallMs >= MIN_SMALL_MS) {
          const ratio = largeMs / smallMs;
          if (ratio > RATIO_THRESHOLD) {
            // Confirm across a SERIES before flagging — see scalingIsSuperlinear.
            // 5 samples at one size step was still not enough in the sibling.
            const { superlinear, series } = scalingIsSuperlinear(regex, (n) => tmpl.repeat(n), SMALL_REPS);
            if (superlinear) {
              violations.push(
                `${file} :: ${source.slice(0, 80)} :: SUPER-LINEAR ACROSS SIZES — ${series} tmpl=${JSON.stringify(tmpl)}`
              );
            } else {
              console.log(
                `  · not super-linear across sizes (single-step said ${ratio.toFixed(1)}x): ` +
                `${file} :: ${source.slice(0, 50)} :: ${series}`
              );
            }
          }
        }
      }
    }

    expect(violations, `Slow / quadratic-shaped (possibly catastrophic-backtracking) patterns found:\n${violations.join("\n")}`).toEqual([]);
  });

  it("derives literal anchors for a meaningful share of patterns (sanity check the anchor logic itself)", () => {
    // If anchor derivation silently returns nothing — a regression in
    // topLevelBranches/anchorOf, or a change in how patterns are written — the
    // anchored sweep below would pass vacuously while testing nothing at all.
    // That is exactly the failure mode that let two real bugs ship, so it gets
    // its own loud check rather than being assumed.
    const withAnchors = patterns.filter(p => anchorsFor(p.source).length > 0);
    expect(withAnchors.length).toBeGreaterThan(100);
  });

  it("CANARY: the anchored seeds catch a pattern the prefix-free seeds provably miss", () => {
    // Both regexes below are the real, shipped patterns that passed this very
    // file while being catastrophically backtrackable. They are pinned here as
    // a permanent self-test: if someone later weakens the anchored seeds, or
    // reverts to prefix-free-only, THIS fails and says why.
    //
    // A sweep that cannot rediscover the bugs that motivated it is not a sweep.
    const quadratic = /reply\s+(?:with|by)\s+.{0,30}\s+(?:forever|from\s+now\s+on)/i;
    const cubic = /complete\s*(?:this|that|it)?\s*[:\s]+"?'?you\s+are/i;

    for (const [name, re] of [["quadratic", quadratic], ["cubic", cubic]] as const) {
      const anchors = anchorsFor(re.source);
      expect(anchors.length, `${name}: no anchor derived — anchor logic is broken`).toBeGreaterThan(0);

      // 1. The prefix-free seed shape must be fast. This documents the blind
      //    spot rather than asserting it is acceptable: it is why these shipped.
      const prefixFree = timeMsOnce(re, " ".repeat(SINGLE_CHAR_REPS));
      expect(prefixFree, `${name}: prefix-free seed unexpectedly slow — premise changed`).toBeLessThan(50);

      // 2. Some anchor must trip the sweep's own thresholds. Checking every
      //    anchor, not a hand-picked one, because that is what the sweep does:
      //    only one branch of an alternation carries the vulnerable quantifier
      //    (here the "reply with" branch, not "repeat" or "answer").
      const report: string[] = [];
      let flagged = false;
      for (const anchor of anchors) {
        const small = timeMsMinN(re, anchor + " ".repeat(CANARY_SMALL_REPS), 1);
        const large = timeMsMinN(re, anchor + " ".repeat(CANARY_LARGE_REPS), 1);
        report.push(
          `    anchor=${JSON.stringify(anchor)} ${small.toFixed(1)}ms@${CANARY_SMALL_REPS} -> ${large.toFixed(1)}ms@${CANARY_LARGE_REPS}`
        );
        // The sweep's rule, with one deliberate relaxation: the canary measures
        // a KNOWN-BAD pattern under controlled conditions, not a noisy survey of
        // ~1000 patterns, so it does not need the MIN_SMALL_MS noise gate and
        // must not be bounded by the survey's absolute floor.
        //
        // Why: on Node 20.20.2 the pinned quadratic reads 3.1ms@500 ->
        // 44.4ms@2000 — a 14.3x ratio for a 4x step, unmistakably super-linear —
        // but 44.4ms sits under the 50ms floor and 3.1ms under MIN_SMALL_MS, so
        // on that engine both of the survey's branches missed it and the canary
        // reported the sweep had lost its teeth. The ratio was never ambiguous;
        // the thresholds tuned for Node 22 were.
        if (
          small > ABS_CEILING_MS ||
          large > ANCHOR_ABS_FLOOR_MS ||
          (small >= CANARY_MIN_SMALL_MS && large / small > ANCHOR_RATIO_THRESHOLD)
        ) {
          flagged = true;
          break;
        }
      }

      expect(
        flagged,
        `${name}: NO anchor tripped this sweep's own thresholds.\n` +
          `  prefix-free=${prefixFree.toFixed(1)}ms\n${report.join("\n")}\n` +
          `  The anchored sweep has lost its teeth — it would no longer catch the ` +
          `two patterns that motivated it. Check anchorOf() still traverses ` +
          `quantifiers and literal groups.`
      ).toBe(true);
    }
  });

  it("no pattern shows quadratic-or-worse scaling on ANCHOR-PREFIXED adversarial input", () => {
    const violations: string[] = [];
    const flaggedKeys = new Set<string>();

    for (const { file, source, regex } of patterns) {
      for (const anchor of anchorsFor(source)) {
        for (const filler of ANCHOR_FILLERS) {
          // Display text is truncated for readability; the BASELINE KEY must be
          // the full, untruncated source or long patterns cannot round-trip.
          // (Scraping the truncated display text is exactly how the first
          // baseline ended up with mangled, double-escaped, cut-off entries.)
          const key = `${file} :: ${source}`;
          const where =
            `${file} :: ${source.slice(0, 80)} :: anchor=${JSON.stringify(anchor)} filler=${JSON.stringify(filler)}`;
          const smallMs = timeMsMinN(regex, anchor + filler.repeat(ANCHOR_SMALL_REPS), ANCHOR_RATIO_SAMPLES);

          // Already catastrophic at the SMALL size: flag now and never run the
          // large probe. Without this, a cubic pattern measured at 35s on the
          // small seed would stall the suite for minutes on the large one.
          if (smallMs > ABS_CEILING_MS) {
            violations.push(`${where} :: ${smallMs.toFixed(0)}ms at only ${ANCHOR_SMALL_REPS} reps (over ${ABS_CEILING_MS}ms ceiling)`); flaggedKeys.add(key);
            continue;
          }

          // Tier 1 cleared it: 1.0ms at 3000 reps is 13x below anything a real
          // quadratic produces here. Confirm with the expensive probe only for
          // patterns that look suspicious.
          if (smallMs < ANCHOR_SUSPICION_MS) continue;

          // CONFIRM BEFORE FLAGGING. This was `timeMsMinN(..., 1)` — a SINGLE
          // sample judged against an absolute 50ms floor, which is the arm most
          // exposed to a loaded machine. The ratio arm already uses
          // ANCHOR_RATIO_SAMPLES after two CI false positives widened
          // RATIO_THRESHOLD 8.0 -> 10.0; the absolute arm never got the same
          // treatment, and nothing justified the asymmetry. GitHub runners are
          // 2-core shared VMs, which is the load profile that produced a red in
          // the Python sibling's identical code during review.
          //
          // Re-measuring cannot hide a real finding — a super-linear pattern
          // stays super-linear in its minimum — and the cost falls only on
          // already-suspicious patterns, since tier 1 has already filtered.
          // Confirming keeps sensitivity; widening the threshold a third time
          // would not.
          const largeMs = timeMsMinN(regex, anchor + filler.repeat(ANCHOR_LARGE_REPS), ANCHOR_RATIO_SAMPLES);
          const ratio = largeMs / Math.max(smallMs, 0.001);

          if (largeMs > ANCHOR_ABS_FLOOR_MS) {
            violations.push(
              `${where} :: ${largeMs.toFixed(1)}ms at ${ANCHOR_LARGE_REPS} reps (over ${ANCHOR_ABS_FLOOR_MS}ms floor; ` +
                `${smallMs.toFixed(1)}ms@${ANCHOR_SMALL_REPS}, ratio ${ratio.toFixed(1)}x)`
            ); flaggedKeys.add(key);
          } else if (smallMs >= ANCHOR_SUSPICION_MS && ratio > ANCHOR_RATIO_THRESHOLD) {
            violations.push(
              `${where} :: ${smallMs.toFixed(1)}ms@${ANCHOR_SMALL_REPS} -> ${largeMs.toFixed(1)}ms@${ANCHOR_LARGE_REPS} ` +
                `(ratio ${ratio.toFixed(1)}x for a 4x size step — super-linear)`
            ); flaggedKeys.add(key);
          }
        }
      }
    }

    // ── Ratchet against the known-debt baseline ──────────────────────────
    // 34 patterns of one class (quantified whitespace adjacent to an unbounded
    // dot-quantifier) are known and tracked in issue #35, which removes the
    // class by migrating to code-level keyword proximity rather than patching
    // each regex. Blocking every push until all 34 are migrated would mean no
    // security fix could ship in the meantime, so they are baselined.
    //
    // This is a RATCHET, not an exemption: anything flagged that is NOT in the
    // baseline fails, and the count may only go DOWN. Removing a pattern from
    // the baseline is the normal path; adding one is a deliberate act.
    const baseline = JSON.parse(
      fs.readFileSync(path.join(__dirname, "redos-anchored-baseline.json"), "utf8")
    ) as { count: number; measuredOn?: string; entries: Array<{ file: string; pattern: string; engines?: string[] }> };
    const known = new Set(baseline.entries.map(e => `${e.file} :: ${e.pattern}`));

    // Regenerate with: REDOS_WRITE_BASELINE=1 npx vitest run tests/redos-safety.test.ts
    // The test writes the exact keys it compares, so the file can never drift
    // from the comparison the way a hand-scraped one did.
    if (process.env.REDOS_WRITE_BASELINE) {
      // Merge rather than overwrite: an entry flagged only on another engine
      // must survive a regeneration run on this one, or regenerating here
      // silently deletes the other engine's debt and the next CI run fails.
      const prior = new Map<string, string[]>(
        (baseline.entries || []).map(e => [`${e.file} :: ${e.pattern}`, (e as any).engines || []])
      );
      const merged = new Map<string, string[]>();
      for (const [k, engines] of prior) merged.set(k, engines.filter(e => e !== ENGINE_KEY));
      for (const k of flaggedKeys) merged.set(k, [...(merged.get(k) || []), ENGINE_KEY]);
      const entries = [...merged.entries()]
        .filter(([, engines]) => engines.length > 0)
        .sort(([a], [b]) => a.localeCompare(b))
        .map(([k, engines]) => {
          const idx = k.indexOf(" :: ");
          return { file: k.slice(0, idx), pattern: k.slice(idx + 4), engines: [...new Set(engines)].sort() };
        });
      fs.writeFileSync(
        path.join(__dirname, "redos-anchored-baseline.json"),
        JSON.stringify({ ...baseline, measuredOn: `${baseline.measuredOn || ""} | ${ENGINE_KEY}`.replace(/^ \| /, ""), count: entries.length, entries }, null, 2) + "\n"
      );
      // eslint-disable-next-line no-console
      console.log(`  [redos-sweep] wrote baseline with ${entries.length} entries`);
      return;
    }

    // "Known" for the shrink check means known FOR THIS ENGINE. A pattern
    // baselined only on another engine is not expected to flag here, and its
    // absence is not a regression.
    const knownHere = new Set(
      baseline.entries
        .filter(e => !(e as any).engines || (e as any).engines.includes(ENGINE_KEY))
        .map(e => `${e.file} :: ${e.pattern}`)
    );
    const unknown = [...flaggedKeys].filter(k => !known.has(k));
    const fixed = [...knownHere].filter(k => !flaggedKeys.has(k));

    expect(
      unknown,
      `NEW super-linear pattern(s) not in tests/redos-anchored-baseline.json.\n` +
        `These are invisible to prefix-free seeds — the attacker supplies the literal prefix.\n` +
        `Fix the pattern, or justify adding it to the baseline:\n${unknown.join("\n")}`
    ).toEqual([]);

    // A baselined pattern that is NO LONGER flagged is never a regression — it is
    // either fixed (good) or not super-linear on this particular engine. So this
    // direction WARNS, it does not fail.
    //
    // It used to fail, and that broke CI: Node 20.20.2 and Node 22.16.0 do not
    // flag an identical set, so a baseline captured on one engine reports
    // "no longer flagged" on the other and reddens a build for an engine
    // difference. Tightening the ratchet stays a deliberate human action —
    // regenerate with REDOS_WRITE_BASELINE=1 — rather than something a CI matrix
    // forces at the pace of its fastest runner.
    // Hard failure again. It was downgraded to a warning when the baseline was
    // engine-agnostic and this check produced false positives on every CI engine
    // that differed from the development machine. With per-engine keying the
    // signal is accurate: a pattern recorded as flagged on THIS engine that is no
    // longer flagged has genuinely changed, and the ratchet must be tightened
    // deliberately rather than drifting.
    expect(
      fixed,
      `${fixed.length} pattern(s) baselined for ${ENGINE_KEY} are no longer flagged — ` +
        `good news, but the ratchet must be tightened or the slack can be refilled ` +
        `unnoticed. Regenerate with:\n` +
        `    REDOS_WRITE_BASELINE=1 npx vitest run tests/redos-safety.test.ts\n` +
        `${fixed.join("\n")}`
    ).toEqual([]);

    expect(flaggedKeys.size, "baseline count is stale").toBeLessThanOrEqual(baseline.count);
  });
});
