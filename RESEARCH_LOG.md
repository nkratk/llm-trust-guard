# Research log

Every change that relies on an external threat, technique, or benchmark records a
dated entry here: what we searched, the sources (with links), the conclusion, and
the **as-of** date. This is how we answer "is the research current?" with evidence
instead of memory. Newest first.

---

## 2026-06-09 — v4.21.0 — pluggable AST code-analysis (CodeAnalyzerBackend)

**As-of date for the search:** 2026-06 (June 2026).

**Questions searched** — is regex the current best practice for code static analysis, or
AST? Best maintained JS/TS AST parser as of 2026 for a zero-dependency library?

**Sources**
- JS AST parsers 2026 (acorn vs babel vs espree): https://www.pkgpulse.com/guides/acorn-vs-babel-parser-vs-espree-javascript-ast-parsers-2026
- Oxc parser (Rust, fastest/most-conformant): https://oxc.rs/docs/learn/architecture/parser
- Oxc vs SWC 2026: https://www.pkgpulse.com/guides/oxc-vs-swc-rust-javascript-toolchain-2026

**Conclusions**
- Regex code analysis is **not** 2026 state of the art — AST is. JS has **no stdlib
  parser**: acorn (~20M weekly, ~100KB, ESTree) is the minimal choice, oxc (Rust, modular
  `oxc_parser`) the fast one; both actively maintained (Shopify/Airbnb on Oxlint).
- Bundling any parser would break the npm zero-dependency guarantee, so we shipped a
  **pluggable `CodeAnalyzerBackend` seam** (default regex/zero-dep) + an acorn reference in
  `examples/`. Measured 3/3 JS escape gadgets missed by regex → blocked with the backend
  (RESULTS-v4.21.0.md). The Python package uses stdlib `ast` directly (v0.10.3).
- Still NOT adding a runtime sandbox — that stays a host concern (gVisor/Firecracker/WASM).

## 2026-06-08 — v4.20.2 — benign-context suppression

**As-of date for the search:** 2026-06 (June 2026).

**Questions searched**
- Latest prompt-injection attack techniques / jailbreaks 2026.
- False-positive reduction & benign/negation context handling in injection detection.
- Agentic injection benchmarks (AgentDojo, InjecAgent) and whether they're saturated.
- Is the benign-context-suppression approach endorsed by current research?
- WildChat-1M: still the right FPR corpus, or a newer version? Is it gated?

**Sources**
- AlignSentinel — alignment-aware injection detection: https://arxiv.org/pdf/2602.13597
- Google — prompt injections on the web (2026): https://blog.google/security/prompt-injections-web/
- Prompt-injection defense techniques 2026: https://tokenmix.ai/blog/prompt-injection-defense-techniques-2026
- ChatInject (forged role tags in tool outputs): https://arxiv.org/pdf/2509.22830
- AgentDojo: https://openreview.net/forum?id=m1YYAQjO3w
- InjecAgent: https://arxiv.org/pdf/2403.02691
- WildChat-1M (non-toxic, ungated): https://huggingface.co/datasets/allenai/WildChat-1M

**Conclusions**
- The dominant FP driver in 2026 is "treat any instruction-bearing input as malicious";
  the endorsed fix is distinguishing *aligned/benign* objects from *misaligned*
  instructions (AlignSentinel, Google). Our benign-context suppression is exactly that
  heuristic — approach validated.
- Research stresses the paired risk: such heuristics can open **false negatives**. We
  added an adversarial bypass probe + a suppression veto in response; both committed.
- WildChat-1M is the correct, still-standard FPR corpus and is **ungated** (only
  `WildChat-1M-Full` is gated). It is ~Oct 2024 — old, but using it is intentional:
  it's the corpus our published 2.73% number is pinned to, so it's required for
  comparability. Documented in RESULTS-v4.20.2.md.
- Out-of-scope but logged for future work: ChatInject role-tag patterns belong in
  `ToolResultGuard`; AgentDojo/InjecAgent are the right harnesses to score the agentic
  guards.

**Result:** shipped benign-context suppression + veto; no claim of WildChat FPR
movement (measured flat at 493/4.93%).

## 2026-12-19 — v4.32.7 (no release) — OWASP 2026 re-scan, full cadence

**As-of date for the search:** 2026-12 (December 2026).

This is a full re-scan of all six tracked topics, not a partial one. G10 had
lapsed (lastFullScan 2026-06-09, 193d against a 180d TTL), so every topic was
overdue. Findings are tracked in `specs/002-owasp-2026-alignment/` and as
issues #27-#34 (npm) / #16-#17 (python). **Clearing G10 records that the scan
happened; it does not close the findings.**

**Questions searched**
- Has the OWASP Top 10 for LLM Applications changed since the 2025 pin?
- Is the Agentic (ASI) 2026 list still current, and is there anything new alongside it?
- Are AgentDojo / InjecAgent still the right agentic harnesses, or saturated?
- Any new MCP sampling / tool-poisoning research since Unit42 + ChatInject?
- Successors or revisions to AlignSentinel for alignment-aware FP reduction?
- Are acorn (JS seam) and stdlib `ast` (Python) still the right parsers?

**Sources**
- OWASP LLM Top 10 2026, canonical: https://github.com/GenAI-Security-Project/GenAI-LLM-Top10 (`2026/final`)
- OWASP GenAI Security Project: https://genai.owasp.org/llm-top-10/
- OWASP Top 10 for Agentic Applications 2026 (PDF): https://genai.owasp.org/wp-content/uploads/2026/11/OWASP-Top-10-for-Agentic-Applications-2026-12.6-1-1.pdf
- AgentDyn (open-ended agentic IPI benchmark): https://arxiv.org/html/2602.03117v1
- AutoDojo (generative/adaptive IPI benchmark): https://arxiv.org/html/2606.15057
- Scaling Adaptive Prompt Injection Attacks with Agent Swarms: https://arxiv.org/html/2611.11861v1
- Passing the Test You Trained On — re-evaluating IPI detectors: https://arxiv.org/html/2610.03448v1
- MCPTox (tool-poisoning benchmark, 45 real servers / 353 tools): https://arxiv.org/pdf/2508.14925
- MCP tool poisoning cross-framework measurement study: https://arxiv.org/pdf/2611.03555
- AlignSentinel v2: https://arxiv.org/html/2602.13597v2
- SCOUT (pre-hoc adaptive detector allocation): https://arxiv.org/pdf/2605.30837
- oxc parser (production-ready, ESTree-conformant): https://github.com/oxc-project/oxc

**Conclusions**

1. **OWASP LLM Top 10 moved to 2026 (published 2026-08-04) and was RENUMBERED.**
   The pin changes 2025 -> 2026. Consequences for shipped identifiers: Unbounded
   Consumption LLM10->LLM06; Improper Output Handling LLM05->LLM10; Excessive
   Agency LLM06->LLM03; System Prompt Leakage LLM07 -> **LLM08 Hidden Context
   Exposure**, renamed and broadened to cover tool-schema enumeration and
   guardrail-disclosure probing. Undated identifiers in our source are now
   actively wrong — `token-cost-guard`'s `OWASP LLM10` most visibly (#27).
   Upstream also now ships nine version-pinned machine-readable mapping JSONs at
   `2026/final/mappings/`, which removes any reason to hand-maintain a crosswalk.
2. **Agentic (ASI01-ASI10) 2026 pin is unchanged and still current**, now joined
   by an **Agent Control Standard**. No action beyond the title errors in our
   guard headers (#29).
3. **AgentDojo is saturated and is no longer sufficient on its own.** System-level
   firewall / dual-LLM defenses drive ASR to near zero, and only 6 of its 97 tasks
   are genuinely open-ended. AgentDyn and AutoDojo exist specifically because of
   this; AutoDojo generates injections adaptively per agent+defense. This
   corroborates the 2026 LLM01 text's position that static ASR benchmarks mislead
   and that red-teaming must be adaptive with the defense disclosed. **Direct
   relevance to our claims**: our 82.1% internal recall is a static number on a
   corpus we authored. Our 10.3% on 15,000 external `verazuo/jailbreak_llms`
   prompts is the number that survives this critique, and it is currently
   unpublished (#33).
4. **MCP research has matured substantially.** MCPTox benchmarks tool poisoning
   over 45 real servers / 353 real tools (1,348 cases) and finds more capable
   models are often *more* exploitable. A May 2026 ecosystem study found 7,973
   live remote MCP servers with **40.55% exposing tools with no authentication**.
   Tool poisoning needs no invocation — the payload is in the description/metadata.
   This is squarely `MCPSecurityGuard` territory and is now a named 2026 LLM01
   control ("audit tool descriptions; pin, sign and verify MCP servers").
5. **AlignSentinel is at v2; approach still endorsed, no replacement needed.**
   DataSentinel (game-theoretic) and SCOUT (pre-hoc detector allocation) are
   adjacent, not substitutes. "Passing the Test You Trained On" is a caution
   worth reading against our own benchmark design, not a tooling change.
6. **Parsers: no forced change.** acorn remains the default seam and stdlib `ast`
   remains correct for Python. `oxc_parser`/`oxc_ast` are now production-ready and
   ESTree-conformant (drop-in with acorn's shape), ~2x faster than swc, and read
   JSX/TS which plain acorn does not. Logged as an available upgrade, not a
   required one. No security finding.

**Result:** no release. Pin advanced 2025 -> 2026 for the LLM Top 10; all six
`checkedAt` dates refreshed. Findings carried as open items in
`specs/002-owasp-2026-alignment/tasks.md` (37 open) and issues #27-#34 / py#16-#17.
