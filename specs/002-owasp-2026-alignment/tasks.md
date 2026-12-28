---
description: "Living status ledger for OWASP 2026 alignment and measurement provenance — READ THIS FIRST in a new session before trusting any prior summary"
---

# Tasks: OWASP 2026 Alignment and Measurement Provenance

**Input**: `specs/002-owasp-2026-alignment/spec.md`

**How to use this file**: a status ledger, not a queue for mechanical
execution. Before trusting it, reconcile against live state:

```
gh issue list --repo nkratk/llm-trust-guard --state all
gh issue list --repo nkratk/llm-trust-guard-python --state all
npm view llm-trust-guard version
pip index versions llm-trust-guard
bash scripts/verify.sh            # which gates are green right now
python3 scripts/check-freshness.py
```

**Last reconciled against live state**: 2026-12-19.

**Current published versions**: npm `llm-trust-guard` **v4.32.7**
(`a23f950`, 2026-07-23), PyPI `llm-trust-guard` **v0.21.6** (`b8bd526`,
2026-07-23). Both repos clean on `main`, 0 ahead / 0 behind at audit time.

**Gate status at audit time**: 10 of 11 gates green. **G10 freshness FAILS** —
`freshness.json` `lastFullScan: 2026-06-09`, `ttlDays: 180`, which lapsed
2026-12-06. No push to either repo can succeed until T001 closes.

**Applies to both repos.** Every task below is npm-first unless marked
`[py-first]`. Python's prerequisite is T019 (the 53 missing `test.py` files) —
per-category numbers across two corpora that differ by 53 threats are not
comparable, so T019 lands before any Python detector work.

---

## Phase 0 — Blocking

- [x] T000 Publishing-identity gate (G14). `scripts/check-identity.sh`,
      `.githooks/identity.conf`, `.githooks/pre-commit`, `.mailmap`; `pre-push`
      wired to pass the ref list to both the range scan and git-lfs. Root cause
      fixed: `user.name` was unset in every scope while `user.email` was set, so
      git derived the name from the macOS gecos field — which is why three name
      spellings exist in published history. Reviewed adversarially; the review
      found that environment checks alone miss `--author=`, `--amend`, rebases,
      cherry-picks and merge commits, so the **push-range history scan** was
      added and is the primary control. Negative-tested red-before-green on all
      branches, including a `Claude <noreply@anthropic.com>` commit that passed
      every environment check and was caught only by the range scan.
      Grandfathered identities are bounded by `GATE_EPOCH` so listing
      `GitHub <noreply@github.com>` cannot whitelist future web-UI commits.
      **Not committed yet** — blocked behind T001 per the discipline in T001.

- [ ] T001 **G10 freshness lapsed — blocks every push.** Record the OWASP 2026
      re-scan: update `freshness.json` `lastFullScan` to the date the audit
      actually completed, and link the evidence artifact (this spec) in the
      commit. Legitimate **only** on those two conditions. G10 asserts scan
      *freshness*, not findings *closure* — the audit found open gaps, and
      clearing the gate while burying the findings in the same commit would be
      the self-certification the gate exists to prevent. T001 and the rest of
      this ledger therefore land together.
      *Issues*: npm#34, py#15
- [ ] T002 npm/Python parity check (carried from 001 T026, never done). Confirm
      whether the confirmed npm bugs from the #7–#16 batch also affect the
      Python sibling. Gates everything else: divergent implementations double
      the cost of every task below.
      *Issues*: py#16

## Phase 1 — Taxonomy correctness (shipped identifiers are wrong)

- [ ] T003 `token-cost-guard` ships undated `OWASP LLM10: Unbounded
      Consumption`. Under 2026, LLM10 is Improper Output Handling. **Both
      repos.** The undated form is the dangerous pattern — it mislabels without
      failing.
      *Issues*: npm#27, py#16
- [ ] T004 `prompt-leakage-guard` cites `LLM07:2025 System Prompt Leakage`;
      the category is renamed and broadened to **LLM08:2026 Hidden Context
      Exposure**, which also covers tool-schema enumeration and
      guardrail-disclosure probing, not just prompt extraction.
      *Issues*: npm#28, py#16
- [ ] T005 `tool-chain-validator` asserts "ASI07: Agent State Corruption" and
      "ASI04: Agent Autonomy Escalation" — both are the wrong titles for those
      identifiers per the project's own README.
      *Issues*: npm#29, py#16
- [ ] T006 `state-persistence-guard` asserts "ASI08: State Corruption"; ASI08 is
      Cascading Failures.
      *Issues*: npm#29, py#16
- [ ] T007 Three-way contradiction between `README.md`, `SECURITY.md` and guard
      header comments (`PolicyGate` LLM05 vs LLM06; `ToolChainValidator` ASI04
      vs ASI02). Resolve by generating all tables from one source.
      *Issues*: npm#30, py#16
- [ ] T008 Single taxonomy module, both implementations. **One edition-tagged
      OWASP identifier carried at runtime** (`llm:2026:LLM01`), result types
      gain the field. Cross-framework tables generated at docs build time from
      the upstream `2026/final/mappings/*.json` — not carried per finding.
      *Issues*: npm#30
- [ ] T009 Lint check asserting every guard header comment, README table,
      SECURITY.md table and CHANGELOG reference equals the taxonomy module. A
      doc generator alone does not fix a hand-written `.d.ts` comment.
      **Break it once before trusting it** (verification protocol).
      *Issues*: npm#30
- [ ] T010 No-invented-identifiers check: every `LLM\d\d` / `ASI\d\d` token in
      either repo must resolve to the taxonomy module's allowed set with an
      edition tag. Catches the harness's `LLM01-2026`, `MCP-2026`, `CVE`.
      *Issues*: npm#27
- [ ] T011 Replace the "9 of 10 LLM risks covered" claim with the generated
      per-category row. Not a restatement — see spec.md "Claims discipline".
- [ ] T012 `RESULTS.md` OWASP coverage table is stale (v4.10.0, 2026-03-24) and
      omits LLM06, LLM08, LLM09 and ASI07 entirely. Regenerate or retire.
      *Issues*: npm#30

## Phase 2 — Published-number provenance

- [ ] T013 `published-numbers.json` manifest: every externally stated number
      (README rates, each `RESULTS-v*.md`, each IEEE Access table value, each
      blog figure) with source, date, and the version it was measured on.
      Pre-commit asserts every number stated in repo docs matches the manifest.
      This is the only commit-time assertion that prevents a published number
      changing quietly.
- [ ] T014 Reconcile the WildChat discrepancy: the README headline states
      `494/10,000 = 4.94%` while the table below states `493/10,000 = 4.93%`.
      Different versions, not labelled as such in place.
      *Issues*: npm#32
- [ ] T015 Publish the external benchmark that is currently unpublished.
      `large-scale-benchmark.test.ts` measures **10.3% detection on 15,000+
      real `verazuo/jailbreak_llms` prompts** and **4.3% FPR on 225,000 safe
      prompts**, while the README leads with Giskard n=35 and Compass n=11.
      A 15,000-prompt third-party result belongs in front of a sample of 11.
      *Issues*: npm#33
- [ ] T016 Pre-push: assert **per-guard** detection count not below last
      published and per-guard FPR not above, against the working-tree build,
      one version in-process. Per-guard because an aggregate hides one guard
      regressing while another gains.
- [ ] T017 Nightly: assert the registry-install number for the newest released
      version equals the pre-push working-tree number. A mismatch is a packaging
      bug. This is the supply-chain claim made executable.
- [ ] T018 Publish the matrix sweep hashes. 18 byte-identical sweeps are only
      evidence if someone outside can match one. Note that 18 self-runs are
      determinism, not reproduction — one independent reproduction is worth more
      than all 18.
      *Issues*: npm#33

## Phase 3 — Corpus

- [ ] T019 `[py-first]` 53 threats have no `test.py` (2,160 Python cells
      absent). Prerequisite for any per-implementation comparison.
      *Issues*: py#17
- [ ] T020 Technique-tag sidecar keyed by threat id — ATLAS 2026.06 primary,
      `ltg:tech:*` for genuinely novel techniques, OWASP derived at report time.
      Catalog bytes unchanged; additive columns only.
- [ ] T021 **15 of 35 public guards have zero threats** and have never been
      exercised by the version matrix (list in spec.md). Two of them —
      `prompt-leakage-guard` and `token-cost-guard` — map to the two categories
      2026 promoted most.
      *Issues*: npm#31, py#16
- [ ] T022 gen-2 dated corpus for the 2026 surfaces, **sourced externally and
      locked before any detector is written**: the 2026 text's own examples,
      garak probes under their licence, public jailbreak sets. Writing the
      detector first and its threats second produces an unfalsifiable
      step-function jump at the version that ships it.
- [ ] T023 Benign-corpus expansion for per-guard FPR: 100 inputs per surface the
      guards actually see (user prompt, tool result, retrieved document, MCP tool
      description, inter-agent message), min 500, target 2,000. **Hard negatives
      are the point** — security documentation, advisories quoting attacks, docs
      containing `rm -rf`. A guardrail that blocks security documentation is
      unusable.
- [ ] T024 Attribute the Python 0.8.0 flake. One cell of 1,134 read
      `2820 / 49.74` on 2026-11-11 and `2819 / 49.72` in the other 17 sweeps.
      Per-threat detail CSVs are now archived per run, so a recurrence is
      attributable.

## Phase 4 — Detectors (table stakes; see spec.md for the honesty constraint)

- [ ] T025 Invisible-Unicode smuggling: tag blocks U+E0000–E007F, variation
      selectors U+FE00–FE0F, U+200B/200C/200D, U+2060. Strip at ingest and at
      render.
- [ ] T026 Payload splitting across fields that recombines at evaluation.
- [ ] T027 MCP tool-description directives; audit tool descriptions; pin and
      verify MCP servers.
- [ ] T028 LLM08 surface: tool-schema enumeration and guardrail-disclosure
      probing.
- [ ] T029 LLM06 surface: special-token and chat-template injection,
      thinking-budget abuse, logit/logprob requests, degenerate-output detection.
- [ ] T030 LLM03 surface: tool-call-versus-stated-intent divergence; write/send/
      delete calls during a read-only task. **Not reliably detectable by a
      zero-dependency rule engine** — ship as a heuristic with a published low
      rate, or show the category uncovered. Claiming coverage is the one option
      that is not available.
- [ ] T031 Carried from 001 T016: `ExternalDataGuard` format-carrier bypass —
      PDF/CSS/OOXML/spreadsheet/SVG, zero format-aware parsing today. Now a
      named 2026 LLM01 control: "filter every modality, apply text filters to
      extracted content."
      *Issues*: npm#13, py#8
- [ ] T032 Carried from 001 T015: `AGENT`-directive filler-word tolerance.
      Attempted and **reverted** — reopened the v4.25.0 false-positive class.
      Regex approaches are exhausted per the CHANGELOG. Needs a different shape
      or an explicit WONTFIX.
      *Issues*: npm#5

## Phase 5 — Backstops the client hooks structurally cannot provide

- [ ] T033 CI job re-running the author/committer range scan server-side.
      Client hooks are advisory: `--no-verify`, a `core.hooksPath` override, or
      `GIT_CONFIG_GLOBAL` bypass them, and GitHub web-UI commits never run hooks
      at all (6 such commits already exist in each repo).
- [ ] T034 Commit signing with vigilant mode, so a forged author renders
      "Unverified". The only server-side attribution control available on a
      free-plan repository — commit-metadata rulesets are Enterprise-only.
- [ ] T035 `gh auth setup-git` if gh should be authoritative for the push
      credential. Today `credential.helper` is `osxkeychain`, so gh's account
      says nothing about which credential actually authenticates an HTTPS push.
      The gate reports this as a note rather than a false pass.

## Carried-over, unresolved from 001

- [ ] T036 None of the 8 filed issues (npm #20–#23, python #8–#11) have been
      addressed (001 T032).
- [ ] T037 File issues for the 3 remaining small-tail buckets (001 T031).

## Phase 6 — ReDoS hardening (details withheld until the advisories publish)

Two private advisories are open: **GHSA-86cx-rv98-j3g4** (npm) and
**GHSA-rvcr-rm26-wc3p** (python). Pattern text, payloads and timings live there,
not in this file — this ledger is public and the fixes are unreleased. Entries
below are deliberately non-specific; read the advisories for the actual detail.

- [ ] T038 **Fix the two reported super-linear patterns** (one per package) and
      the additional, more severe one found during the audit. Apply the
      reporter's suggested shape — require the variable middle section to begin
      and end with a non-blank — which is the general fix for this whole class.
- [ ] T039 **Differential-test every pattern change before shipping.** A regex
      edit in a detection library is a security change in both directions: a
      narrower pattern is a silent false negative. Minimum bar is the bar the
      reporter set — exhaustive over a structural alphabet, boundary cases
      around any `{0,n}` limit, and random fuzz, asserting identical verdicts
      old vs new. 331,555 cases cleared the reported fix; 200,000 cleared it on
      the Python side.
- [ ] T040 **`redos-safety.test.ts` is a false-green gate — this is the real
      defect.** It is titled "every regex in src/" and asserts "no pattern shows
      quadratic-or-worse scaling", and it passed while a quadratic AND a cubic
      pattern were live in `src/`. Cause: its seeds are prefix-free
      (`SINGLE_CHARS.repeat(N)`, `SEED_TEMPLATES.repeat(N)`), and these patterns
      only reach their quantifiers after a literal keyword, so the engine
      rejects at the first character and never backtracks. Replace with an
      anchor-aware sweep that derives a literal prefix per alternation branch
      and prepends it to the filler run. **Break it against both known patterns
      before trusting it** — a sweep that cannot rediscover the bugs that
      motivated it is not a sweep.
- [ ] T041 Port the anchor-aware sweep to the Python package
      (`tests/test_redos_safety.py` has the same prefix-free blind spot).
      CPython `re` is backtracking and measured *more* severely affected than
      Node on the shared pattern.
- [ ] T042 The npm extractor is AST-based and resolves `new RegExp(...)`; the
      audit sweep used literal scanning only. Reconcile the two so coverage is
      provably complete rather than approximately so, and log the count.
- [ ] T043 **Detection parity gap found during the audit**: npm's
      `complete_you_are` tolerates a filler word that Python's does not, so
      Python misses a phrasing npm catches. The npm tolerance is also what
      introduced the worse ReDoS. Decide the intended behaviour once, implement
      it in both, and treat it as a worked example for T002 parity.
- [ ] T044 `SECURITY.md` shipped `security@example.com (replace with actual
      contact)` and private vulnerability reporting was disabled, so the
      reporter had to find a personal address. Reporting is now **enabled on
      both repos**; the placeholder address still needs replacing.
- [ ] T045 Add a length guard, or document a maximum inspected length, at the
      public guard entry points. Every finding here needs several thousand
      attacker-controlled characters; a documented bound turns a DoS into a
      rejected input and is defence in depth against the next one of these.
