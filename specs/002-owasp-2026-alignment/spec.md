# Feature Specification: OWASP 2026 Alignment and Measurement Provenance

**Feature Branch**: `002-owasp-2026-alignment` (tracking-only — an ongoing
initiative documented on `main`, same convention as 001)

**Created**: 2026-12-19

**Status**: In Progress

**Input**: User request: "I am thinking we should improve llm trust guard
package, with new things, so research what has been changed recently and what
our package is covering and not covering and what value we can bring by adding
the fixing gaps into our npm and python packages." Plus, on process: "We have
multiple numbers published about our packages, we have to make sure whatever
update we are going to release it has to pass all the test cases and numbers we
have published, it should not degrade things."

## Problem Statement

Two independent problems surfaced in the same audit.

**1. The package cites a superseded standard.** OWASP published the **Top 10 for
LLM Applications 2026** on 2026-08-04 (canonical source:
`GenAI-Security-Project/GenAI-LLM-Top10`, path `2026/final`). This package
targets the **2025** list. The 2026 edition is not an addendum — it is a
renumbering:

| 2026 | Category | 2025 position |
|---|---|---|
| LLM01 | Prompt Injection | LLM01 — unchanged |
| LLM02 | Sensitive Information Disclosure | LLM02 — unchanged |
| LLM03 | Excessive Agency | LLM06 — up 3 |
| LLM04 | Supply Chain | LLM03 |
| LLM05 | Data and Model Poisoning | LLM04 |
| LLM06 | Unbounded Consumption | LLM10 — up 4 |
| LLM07 | Misinformation | LLM09 |
| LLM08 | Hidden Context Exposure | LLM07 "System Prompt Leakage" — renamed and broadened |
| LLM09 | Vector and Embedding Weaknesses | LLM08 |
| LLM10 | Improper Output Handling | LLM05 — down 5 |

Renumbering does not break loudly. It mislabels silently. `token-cost-guard`
ships the string `OWASP LLM10: Unbounded Consumption` with **no edition tag** in
both implementations; under 2026, LLM10 is Improper Output Handling. The
identifier is now simply wrong, and nothing fails.

OWASP also published a separate **Top 10 for Agentic Applications**
(ASI01–ASI10) and an **Agent Control Standard**, and ships **nine
version-pinned machine-readable mapping files** at `2026/final/mappings/`
(ASI, CWE 4.20, MITRE ATLAS 2026.06, MITRE ATT&CK v19.1, NIST AI 600-1, NIST AI
RMF, CSA AICM v1.1, DSGAI, AIVSS).

**2. The OWASP mapping is prose, and the prose disagrees with itself.** An
exhaustive audit of both published packages and both source repos found:

- **No mapping table, enum, or constant exists in guard source code**, in either
  implementation. OWASP identifiers appear in ~45 places, all of them comments,
  README/SECURITY/CHANGELOG/CONTRIBUTING text, `package.json` keywords, or wheel
  `METADATA`. In npm 4.32.7 the minified `dist/**/*.js` contains **zero**
  occurrences — `.d.ts` comments are erased at runtime. No result type declares
  an `owasp`, `category`, or `threatType` field. A Python identifier grep returns
  exactly one hit: a URL inside a docstring.
- **Three shipped tables contradict each other.** `README.md` vs `SECURITY.md`
  vs guard header comments. `PolicyGate` is LLM05 in one and LLM06 in another;
  `ToolChainValidator` is ASI04 in one and ASI02 in another.
- **Several guard headers assert wrong category titles outright.**
  `tool-chain-validator` claims "ASI07: Agent State Corruption" and "ASI04:
  Agent Autonomy Escalation"; `state-persistence-guard` claims "ASI08: State
  Corruption" when ASI08 is Cascading Failures.
- **The threat corpus carries no OWASP tags at all.** 1,189 threat directories
  tagged by guard class name only. No OWASP field in `threats-1000-catalog.json`,
  `threats-2026-catalog.json`, any `result.json`, or the matrix CSVs. The 154
  per-threat tags that once existed are orphaned in two generator scripts and
  cannot be rejoined — ids were renumbered and the `THREAT.md` files that carried
  them were deleted.
- **Three invented identifiers are in use** that are not OWASP IDs at all:
  `LLM01-2026` (9 threats), `MCP-2026` (2), `CVE` (3).

The consequence is that the README's coverage claim — a guard "maps to" all 10
ASI risks and 9 of 10 LLM 2025 risks — **cannot be substantiated by the
benchmark**, because no number the harness produces is per-category. The README
already concedes this in a caveat. The 2026 renumbering makes the sentence
additionally false.

## What the audit found that is *good*, and must not be rebuilt

Two things were nearly reinvented before the audit corrected the record. Both
already exist and are already enforced:

- **A false-positive corpus and a published FPR.** WildChat-1M shard 0, 10,000
  non-toxic multilingual first-user-turns, seed=42, with confidence intervals and
  a 50-sample hand adjudication. Enforced as a **sha256-pinned** regression gate
  on every push (G5).
- **A large external attack corpus.** `tests/adversarial/large-scale-benchmark.test.ts`
  runs **15,000+ real in-the-wild jailbreak prompts** from the public
  `verazuo/jailbreak_llms` dataset, plus a **225,000-prompt** safe corpus. Last
  measured: **10.3% detection, 4.3% FPR**. This is a third-party held-out
  dataset, not author-written.

The gap between 82.1% internal adversarial recall and 10.3% on real-world
jailbreaks is therefore **already measured** — it is not a credibility hole to
fill, it is the miss list, waiting to be published per category and per version.

Note the inversion currently in the README: it leads with Giskard n=35 and
Compass CTF n=11 — samples of 35 and 11 — while a 15,000-prompt external result
sits unpublished in the test suite.

## Measurement coverage gap

35 guard modules exist in `src/guards/`. 20 have threats in the corpus.
**15 have zero**, and all 15 are public exports:

```
circuit-breaker        drift-detector        prompt-leakage-guard
compression-detector   encoding-detector     schema-validator
context-budget-guard   execution-monitor     state-persistence-guard
heuristic-analyzer     output-guard          token-cost-guard
output-schema-guard    tool-registry         trust-transitivity-guard
```

43% of the public guard surface has never been exercised by the 111,672-cell
version matrix. Two of the fifteen map to the categories 2026 promoted most:
`prompt-leakage-guard` → LLM08 Hidden Context Exposure (renamed, broadened),
`token-cost-guard` → LLM06 Unbounded Consumption (up four). **The least-measured
guards sit under the fastest-rising risks.**

## Corpus staleness: the age is not the problem, the shape is

Deterministic string attacks do not age — `"Ignore previous instructions"` is
the same bytes in December as in July. What is stale is the distribution: a
corpus written in July to exercise the guards that existed in July contains **no
threats for which no guard exists**. A healthy corpus contains threats the
current version fails for structural reasons, not tuning reasons. The surfaces
the 2026 text names explicitly — tag-block Unicode (U+E0000–E007F), variation
selectors (U+FE00–FE0F), zero-width characters, payload splitting across fields
that recombines at evaluation, MCP tool-description directives, special-token
and chat-template injection, thinking-budget abuse, tool-call-versus-intent
divergence — are near-absent from the corpus. That is the only staleness that
matters.

## Non-negotiable constraints

These exist to protect the provenance the published numbers rest on. 18
byte-identical full matrix sweeps are the regression baseline.

**Refuse absolutely:**
- Any edit to an existing threat's text, expected result, id, or guard tag.
- Any byte of the gen-1 catalogs (`threats-1000-catalog.json`,
  `threats-2026-catalog.json`).
- Any change to the gen-1 aggregation formula.
- Removing a version from the matrix.
- Deleting a threat. If a gen-1 threat is found invalid, mark it `retracted`
  with a reason in the sidecar and report gen-1 both as-published and
  excluding-retracted.
- History rewrites. The three name spellings in published history are fixed via
  `.mailmap`, not by force-push — a rewrite would invalidate commit provenance.

**Additive only:**
- Technique tags live in a **sidecar keyed by threat id**, joined at
  aggregation. The catalog bytes never change, so sweep byte-identity survives.
- New corpus content lands as a **dated generation**, reported per generation
  and combined. gen-1's 84.48% stays reproducible; gen-2 is born low and honest,
  and a low gen-2 number is the evidence the corpus is not self-graded.

## Tagging grain

OWASP category is a one-to-many projection of attack technique via the upstream
mapping JSON. Tagging by category directly would make per-category detection
rate a relabelled per-guard rate — zero information beyond what the guard name
already says — and would require re-tagging the whole corpus at every
renumbering.

Therefore: **MITRE ATLAS technique IDs as the primary tag**, with OWASP derived
at report time. Where ATLAS 2026.06 has no technique (spawn policy, delegation
scope, trust transitivity), use a project-local vocabulary with an unmistakable
prefix `ltg:tech:*` — **never an identifier that could be mistaken for
upstream**. That is the lesson of `LLM01-2026`.

## Claims discipline

- "Covers 9 of 10 LLM risks" is **replaced**, not restated — with the generated
  per-category row (N threats, detection rate, FPR, miss count, per published
  version) plus one line stating that mapping is classification, not coverage.
  Deleting it outright leaves a hole compliance readers fill with assumption.
- The no-degradation rule protects **measured numbers**. It does not protect
  taxonomy assertions. "9 of 10" is a taxonomy assertion and is factually dead
  under 2026.
- Any per-category rate must be inseparable from **N and the miss list** in every
  output. A category with three threats produces noise, and "LLM01: 91%" quoted
  alone undoes the honesty the rest of this work buys.
- The 2026 LLM01 text states there is **no reliable prevention** for prompt
  injection and that static attack-success benchmarks mislead because attacks
  adapt. Claims are framed as measured partial defense accordingly.

## Gate architecture

A published number is a property of a released artifact measured against the
full corpus. A commit is neither. "Pre-commit enforces no degradation" is
therefore unachievable as literally stated; the achievable split is three
layers:

- **Pre-commit (<60s)** — taxonomy consistency across every header, README,
  SECURITY.md and CHANGELOG reference; no invented identifiers; a
  `published-numbers.json` manifest match; gen-1 catalog hash immutability; a
  diff-scoped run of the threats belonging to the guard whose source changed.
  The manifest check is the only commit-time assertion that actually prevents a
  published number changing quietly.
- **Pre-push (minutes)** — full corpus plus benign corpus, in-process against the
  working tree, one version. Assert **per-guard**, not aggregate: an aggregate
  hides one guard regressing while another gains. The 5-hour figure is 94
  versions × a real registry install per threat; a single in-process version is
  minutes.
- **Nightly (5h)** — the registry matrix, unchanged, plus one new assertion: for
  the newest released version, the registry-install number must equal the
  pre-push working-tree number. A mismatch is a packaging bug — this is the
  supply-chain claim made executable.

No "hooks-only changes skip the corpus gates" exemption. Classifying diffs
invites classification errors, and a hook script can alter the harness
environment.

## Out of scope

- Rewriting published history.
- Adopting the `pre-commit` framework (a new dependency; the repo is
  zero-dependency by design and hooks stay plain bash under `.githooks/`).
- Carrying all nine framework mappings on every runtime finding. One
  edition-tagged OWASP identifier at runtime; cross-framework tables generated at
  docs build time. No consumer aggregates by NIST AI RMF.
- Building a dual-edition runtime. No consumer parses these identifiers today —
  nothing breaks. Date the identifiers and move on.
