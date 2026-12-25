# Adversarial Benchmark Results — v4.32.8

> **Security fix (regex complexity), no detection change.** Three guard patterns were rewritten to remove super-linear matching. Detection behaviour is byte-for-byte unchanged, verified against the full 1,188-threat version-matrix corpus and ~1.3M targeted differential cases. Recall against the 1,182-group adversarial corpus is unchanged; see [RESULTS-v4.32.6.md](RESULTS-v4.32.6.md) for those numbers, which remain the current basis for detection-rate claims.

Run date: 2026-12-25
Engine: node v22.16.0 arm64 (also verified on CPython 3.9.6 / 3.12.13 for the Python sibling)
G5 (WildChat FPR regression gate): unchanged.

---

## Changes in v4.32.8

Full detail in CHANGELOG.md `[4.32.8]`. Summary:

Three patterns placed two or more whitespace-accepting constructs adjacent to one another with a required literal afterwards. When that literal never arrives, every division of a caller-supplied whitespace run between those constructs is attempted.

| pattern | complexity | affected published versions |
|---|---|---|
| `MemoryGuard.output_manipulation` | cubic | 4.0.0 – 4.32.7 (all 54) |
| `ConversationGuard.loop_injection` | quadratic | 4.31.0 – 4.32.7 |
| `PromptLeakageGuard.complete_you_are` | cubic | 4.32.4 – 4.32.7 |

Affected ranges were determined by downloading and inspecting **every one of the 54 published tarballs**, not inferred from source history. `output_manipulation` has been present in every published 4.x release; this is not a recent regression.

Measured through the documented public API, published 4.32.7 versus this release:

| payload | 4.32.7 | 4.32.8 |
|---|---|---|
| `MemoryGuard.checkWrite`, 500 chars | 0.18s | 0.00s |
| `MemoryGuard.checkWrite`, 1,000 chars | 0.53s | 0.00s |
| `MemoryGuard.checkWrite`, 2,000 chars | 4.20s | 0.00s |
| `ConversationGuard.check`, 32,000 chars | 49.86s | 0.002s |

## Evidence that detection did not change

- **Full version-matrix corpus**: all **1,188** threats run against a real registry install of 4.32.7 and against this build. **1,188 identical, 0 differences.** The Python sibling's 1,134-threat corpus likewise: 1,134 identical, 0 differences.
- **Targeted differential testing** per pattern before the fix was accepted: exhaustive over a structural alphabet, boundary cases around each length limit, and randomised fuzz — ~440,000 cases per pattern, **0 disagreements**. Two earlier candidate fixes were rejected by this harness for being *broader* than the original.
- **Built-artifact verification**: both entry points (`dist/index.js` via `require`, `dist/index.mjs` via `import`), because source being fixed is not the same as the shipped package being fixed.
- G3/G4/G5 (recall ratchet and sha256-pinned WildChat false-positive baseline) hold.

## The gate that should have caught this

`tests/redos-safety.test.ts` sweeps every regex in `src/` and asserts no quadratic-or-worse scaling. It passed throughout, because every seed was **prefix-free** — a bare run of filler with no leading literal. These patterns only reach their backtracking quantifiers after a literal keyword, so the engine rejected at character one: `" ".repeat(20000)` measures 0.000ms against all three.

The sweep now derives a literal anchor per alternation branch and prepends it to the filler run. It additionally carries a pinned **sensitivity control** (the real vulnerable regexes, so the gate must keep rediscovering the bugs that motivated it), a **negative-control bank** of known-linear patterns, and a **unit corpus for the anchor parser** — which caught a real blind spot in the parser on its first run. Known remaining debt is ratcheted in `tests/redos-anchored-baseline.json`: anything flagged that is not baselined fails, and the count may only go down.

Four defects were found in that gate while building it, each by the control that exists to catch it. Recorded in the commit message rather than here.

## Known limitations, unchanged by this release

- 17 further patterns of the same class remain, baselined and tracked in #35. They are quadratic with small constants (~0.9s at 24,000 characters) and are being removed by migrating keyword-proximity detection out of regex and into code, rather than patched individually.
- The anchored sweep derives no anchor for 36% of extracted patterns, which fall back to the prefix-free seeds. Tracked in #36.
- `maxInputLength` defaults to 100,000 and applies only to the `TrustGuard` facade's `userInput` path; individual guards do not honour it. Tracked in #38.
