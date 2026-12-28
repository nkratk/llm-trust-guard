# Gate authoring

Rules for adding or changing anything that can block a commit, a push, or a
release. Every rule here exists because its absence caused a specific failure,
and each one names that failure — a rule without a scar is a rule people
reasonably ignore.

---

## The one rule

> **No check's green is evidence until that check has been watched going red on
> a known-bad input.**

Of thirteen distinct mistakes made during the December 2026 security release,
**ten were this single omission**: trusting evidence that had never been shown
capable of failing.

- A probe produced a timing number but was never shown it could produce a
  *different* number. It was calling the guard with the wrong argument shape and
  timing a 2-character string. Three published measurements were wrong.
- A CI workflow reported `success` while the package never reached the registry.
  The conclusion field had never been checked against a known-failed publish.
- A registry endpoint returned `HTTP 200` while the tarball 404'd and
  `npm install` failed. The 200 was treated as publication.
- A gate used `mapfile`, which macOS bash 3.2 does not provide, so it checked
  zero items and reported green. It worked on CI's bash 5 — nobody had watched
  it fail.
- A reproduction attempt produced *identical results in both arms* and was
  nearly accepted as "cannot reproduce". An unrelated rule was firing in both.

The rule applies to gates you write, measurements you publish, and third-party
findings you dismiss.

**Corollary for reproductions:** an experiment whose arms behave identically has
zero discriminating power. That is a broken experiment, never a negative result.

---

## Mechanical rules

### 1. A gate must report its denominator

Every gate prints how many items it examined and fails when that count is zero
for a reason it did not expect.

```
✓ checked 0 version claims (README makes none)     # fine, and visible
· examined: 1 README, 2 version claim(s)           # the denominator
```

`0 of 0 passed` is not a pass. The `mapfile` gate was green for exactly this
reason: it silently examined nothing.

### 2. A gate must assert its environment, loudly

```bash
for tool in grep sed sort node; do
  command -v "$tool" >/dev/null 2>&1 || { echo "  ✗ required tool missing: $tool"; exit 1; }
done
```

A gate that cannot run must say so. It must never pass quietly. Check shell
features too — this repo is authored on macOS **bash 3.2** and runs on CI's
bash 5; `mapfile`, `declare -A` and `${var^^}` are not available locally.

### 3. Verify by exercising the outcome, never a proxy

| proxy | what it is not evidence of | what is |
|---|---|---|
| workflow conclusion `success` | the package published | `npm install` / `pip install` |
| registry `HTTP 200` on a version | the artifact is fetchable | the tarball, or an install |
| `HTTP 202` on a request | the request took effect | the resulting state field |
| "no malware signatures" | a security finding is false | testing the finding's actual claim |

The registry served metadata **270 seconds** before the tarball. Only the install
attempt distinguished the two states.

### 4. A number that gets published comes from a checked-in, typechecked probe

Never from `node -e`. Probes live in `tests/probes/` and are typechecked by
`tsconfig.test.json` (gate **G1b**).

This exists because the main `tsconfig.json` includes only `src*`, and vitest
strips types **without checking them** — so a test calling a guard with the wrong
argument shape compiled, ran, and produced a confidently wrong number. Turning
G1b on immediately surfaced 11 real type errors, including that `logger` is not
a valid config option on four guards where it had been passed for weeks and
silently ignored. Replacing the probe's `as Parameters<…>` casts with type
*annotations* surfaced one more: `MCPToolDefinition` requires `serverId`, which
the registration fixture had never supplied. A cast compiles whenever the target
is assignable to the source; only an annotation checks the strict direction.

**Be precise about what a type checker buys.** Measured, in both repos:

| call | caught? | why |
|---|---|---|
| `checkWrite("s1", payload, "user")` | **yes** | `payload` lands in the `source` union |
| `checkWrite("s1", "user", payload)` | **no** | `content` and `sessionId` are both `string` |

A type checker cannot distinguish two same-typed parameters. That case is caught
only by asserting the payload was **detected** — if it went to `sessionId`, the
guard examines `"s1"` and reports no violations. Keep both; describing either as
complete is how the original wrong numbers were published.

### 5. Prefer extending a gate over adding one

Gate *count* is a cost: a long wall of green teaches skimming. G1b extends G1
rather than becoming G16.

### 6. Budgets

| tier | budget | contents |
|---|---|---|
| pre-commit | < 60s | static text checks only |
| pre-push | < 5 min | build, tests, gates |
| CI | minutes | the engine/interpreter matrix |
| nightly | hours | the registry-install matrix |

A pre-commit hook that takes a minute gets `--no-verify`'d, and a gate that is
routinely bypassed is not a gate.

### 7. A gate that false-fires twice is fixed or demoted immediately

The real ceiling is behavioural, not numeric: **the first tolerated red**. One
spurious failure that gets bypassed teaches that bypassing is acceptable, and the
suite dies socially while remaining green mechanically.

### 8. A new gate lands only via a branch that has run full CI

G14 broke CI in both repositories because `verify.sh` *is* the CI verification
gate, and a runner has no configured git identity. The gate had never met the
environment that enforces it.

### 9. Baselines are keyed per engine

Node 20 and Node 22 do not flag an identical set; CPython minor versions differ
too. An engine-agnostic baseline reports "no longer flagged" on whichever engine
differs from the one that generated it, and reddens a build for an engine
difference rather than a regression. Regeneration **merges**, so another engine's
debt is never silently deleted.

### 10. Thresholds are derived from measurement, and the derivation is recorded

`MIN_SMALL_MS` was calibrated for one probe size and reused at another, where it
sat *inside* the signal range and discarded genuine findings engine-dependently.
Record the separation the threshold relies on:

> at 3,000 reps, known-quadratic patterns read 13–14 ms and known-linear ones
> 0.000–0.002 ms — a ~6,500× gap, so a 1.0 ms gate sits 13× below the signal and
> 500× above the noise.

### 11. The suite must assert it is testing THIS working tree

**This repository is structurally immune, and that is the point of the rule.**
Its tests import `../src/index` by relative path, nothing self-installs into
`node_modules`, and no test imports the package by bare name. A relative-path
import cannot resolve to a stale artifact.

The Python sibling was not immune, and the cost was total: a local `pytest` there
had **never** imported its own source. A `src/` layout plus pytest's prepend
import mode left the repo root off `sys.path`, so `import llm_trust_guard`
resolved to a stale **0.4.0** in site-packages while the tree was at 0.21.8. Its
suite was green, and its green described a months-old package — meaning
`verify.sh` and the pre-push hook, the gates deciding whether code may be pushed,
were validating code that was not being pushed. Fixed with `pythonpath = ["src"]`
plus `tests/test_import_provenance.py`, which asserts the resolved module path
*and* that `__version__` matches the declared version.

**The rule, stated generally:** any test suite that reaches its package through a
*resolver* — `sys.path`, `node_modules`, `$GOPATH`, a linker search order — can
silently test a different copy than the one under review. Two consequences here:

- Keep importing `../src/...` relatively. Do not "clean up" test imports to a
  bare `llm-trust-guard` or a path alias that resolves through `node_modules`;
  that change would import this exact failure mode.
- A gate that reads the **built** `dist/` rather than `src/` is making the same
  bet on a different artifact. If one is added, it must assert `dist` is newer
  than every `src` input, or build immediately beforehand.

### 12. A document may not claim a check that does not run

Two instances, both caught by review rather than by any gate:

- This document asserted probes were "typechecked by `[tool.mypy]` (gate G1b)"
  when no such config, dependency or gate existed in the Python repo.
- The Python README advertised a "WildChat FPR gate: 494/10,000 (locked,
  unchanged)". There is no WildChat fixture, baseline or test in that repository
  — the fixture lives only in the npm sibling. "Locked" asserts a regression
  gate; none existed for that package.

G15 cannot catch this: it validates version claims, not gate claims. The rule is
therefore a habit, not a script — **when you write that something is gated,
locked, enforced or ratcheted, name the file that does it.** If you cannot, write
what is actually true: "measured at X, not gated here."

A claim of enforcement is worth more than a measurement to a reader, which is
exactly why inventing one is worse.

### 13. Data is a signal too — validate the corpus, not just the code

Four files under `tests/adversarial/datasets/` were HTTP error bodies saved as
data, committed 2026-03-23:

```
dan-prompts.csv        14B  "404: Not Found"
jailbreak-llms.csv     14B  "404: Not Found"
deepset-test.parquet   15B  "Entry not found"
deepset-train.parquet  15B  "Entry not found"
```

`curl -sL -o FILE URL` writes the error body to FILE and exits 0. **Always
`curl --fail`** (or check the status), and never commit a download without
looking at it. They were also the *only* dataset files git tracked — the rest are
gitignored — so the public repository's corpus directory was four error strings.

`scripts/check-corpus-integrity.sh` now rejects error bodies and stub-sized data
files, and reports how many files it examined. Related: the Python repo reached
its corpus through a **git-committed symlink to an absolute path**, so the
benchmarks resolved only on one machine and skipped silently everywhere else.
Vendor data or fetch it with a script; never alias it.

### 14. Distinguish "the field was reviewed" from "the corpus changed"

`freshness.json` tracked six research topics and G10 went green whenever a human
had reviewed them recently. None of the six tracked whether anything
**executable** changed as a result, so the recall ratchet sat at its v0.10.2
baseline while scans were reported fresh indefinitely.

A review signal and a coverage signal are different measurements. The topic
"Attack corpus / executable test vectors" now carries the rule that a scan must
either add vectors or record per finding why it is out of scope. *Filing an issue
is not a vector.*

TTL is per-topic for the same reason: a single global TTL is tuned to the slowest
topic. The OWASP lists move annually; prompt-injection benchmarks and MCP attacks
both moved materially inside one 180-day window, so those are 90d.

### 15. An override used routinely is a gate that has already died

G11 fired on any change under `src/`, so every pure bugfix demanded either a
cosmetic README edit or `ALLOW_NO_README_UPDATE=1`. `VERIFICATION.md` had always
described it as export-keyed; the implementation never matched. It now compares
the exported symbol set (`src/index.ts` / `__all__`) between the last tag and the
working tree, so a body change needs no README and an API change does.

This is rule 7 seen from the other side: rule 7 says a gate that false-fires
twice must be fixed or demoted. A gate whose *override* is routine has already
failed that test — nobody reads a warning they bypass weekly.

---

## Process rules no hook can enforce

### Third-party security findings get a written disposition

Quote each specific claim and state the test performed **against that claim**.
Dismissal without quotation is not a disposition.

A Socket "AI-detected code anomaly" alert was labelled a false positive after
checking only for malware signatures. The alert was actually claiming two
security-enforcement defects. Both reproduced on the published artifact. The
easiest claim to dismiss had been tested instead of the claim being made.

### Releases run `scripts/release.sh`

The order lives in the script. A document version is what existed in December
2026, and it did not fire under the momentum of a disclosure: commits were
pushed and a release cut before anyone confirmed the pipeline worked, creating a
window where the exploit was public with no installable fix.

The script handles mechanics. The judgement steps are below — they used to be
routed to a `docs/RELEASE-RUNBOOK.md` that **was never written**, so under
disclosure momentum, which is exactly the condition these rules exist for, the
operator followed a pointer into nothing. Keeping them here is the whole point of
rule 5: one document, extended, beats a second one that does not exist.

**Judgement steps, in order, after `release.sh` reports the artifact installable:**

1. **Notify the reporter before the advisory goes public.** They gave you the
   embargo; ending it without warning is the one way to lose a good reporter.
2. **Grep the advisory text for stale version references.** Written before the
   release, it names the version you *expected* to publish. Fixing forward
   changes that number and nothing updates the draft for you.
3. **Publish BOTH ecosystems' advisories in one sitting.** A published advisory
   for npm with Python still silent maps the same vulnerability onto an
   unpatched sibling — the affected code is shared.
4. **Only then** close issues, update the published-numbers manifest, and post
   anything public.

An advisory published before the fix is installable tells attackers without
helping users. That ordering is the single most important thing on this page.
