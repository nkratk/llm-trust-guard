# Verification standard

This repo ships a security library. We hold changes to an **eval-gated,
reproducibility-first** bar: nothing is pushed until an automated pipeline proves
it doesn't break the previous version, ships its own tests, is backed by
re-runnable numbers, and is documented for consumers.

> **Framing.** This is *our* standard, inspired by how eval-gated releases work in
> general. It is **not** a description of any third party's internal process —
> inventing that would violate the very "don't claim what you can't show" rule
> this document exists to enforce.

One command runs everything:

```bash
npm run verify          # = bash scripts/verify.sh
```

It is enforced in **two places** so "passed locally" and "passed in CI" mean the
same thing:

1. **Local** — `.githooks/pre-push` runs `scripts/verify.sh` before every push
   (and chains the Git-LFS pre-push hook). Install once: `bash scripts/install-hooks.sh`.
   The hook fetches origin's tags first (`git fetch origin --tags`), since
   G6/G9/G11 all key off `git describe --tags --abbrev=0` — without this, a
   stale local tag can make those gates pass locally while CI (which always
   sees origin's tags) correctly fails on the identical commit.
2. **CI** — `.github/workflows/ci.yml` runs the same script server-side, so it
   cannot be bypassed with `--no-verify`.

## The gates

| # | Gate | What it proves | The concern it answers |
|---|------|----------------|------------------------|
| G1 | Build / typecheck (`npm run build`) | code compiles & bundles | not breaking |
| G2 | Lint (non-blocking) | style | quality |
| G3 | Full unit suite passes (`vitest run`) | behavior intact | "all tests pass" / not breaking |
| G4 | Coverage thresholds (`vitest.config.ts`) | new code is exercised | "new changes have test cases" |
| G5 | **Two-sided regression**: (a) FP — WildChat block count ≤ `baseline.json`, with the fixture pinned by **sha256**; (b) recall — per-category detection ≥ `recall-baseline.json`; (c) curated benign = 0 blocked, adversarial bypass = 0 leaked; (d) **TS↔Python parity** — both ports reproduce `parity-vectors.json` | no FP rise, no recall drop, no port drift | **"not breaking the previous version"** |
| G6 | **New-tests gate**: `src/` changed since last tag ⇒ `tests/` changed too (override `ALLOW_NO_TESTS=1`) | every change is tested | **"new changes should have test cases"** |
| G7 | **CHANGELOG gate**: top version == `package.json` version | release is documented | **"consumers know what changed"** |
| G8 | **Results gate**: `tests/adversarial/RESULTS-v<version>.md` exists | claims are published & reproducible | **"publish the basis for improvement claims"** |
| G9 | **Patch coverage**: changed `src/` lines since last tag must be ≥80% covered (`diff-cover`) | new code is *actually* tested, not hidden behind old coverage | **"new changes should have test cases"** |
| G10 | **Freshness cadence**: `freshness.json` `lastFullScan` / each `checkedAt` within its own `ttlDays` (global 180; 90 for the fast-moving topics), including a topic tracking the attack corpus itself — `scripts/check-freshness.py`, date-only/offline | staleness *blocks* a push instead of lingering | **"definitely verify freshness"** |
| G1b | **Typecheck the tests** (`tsc -p tsconfig.test.json`) — the main `tsconfig.json` covers only `src*`, and vitest strips types *without checking them*, so a probe calling a guard with the wrong argument shape compiled and produced a confidently wrong number | reported numbers come from typechecked code | **"published figures are not guesses"** |
| G11 | **README documents API changes**: `src/index.ts` exports changed since last tag ⇒ `README.md` changed too (override `ALLOW_NO_README_UPDATE=1`) | docs can't drift behind the public API | **"keep README current with new changes"** |
| G12 | **README references the current RESULTS doc** | the published evidence link tracks the release | "claims are reproducible" |
| G14 | **Publishing identity**: commits/pushes carry the maintainer's name and origin, with a push-range history scan | releases are attributable to a person, not a tool | "it ships under my account" |
| G15 | **Shipped documentation**: README has no "Unreleased" marker, every `Fixed in vX.Y.Z` claim exists in the CHANGELOG, the newest claim matches the package version, link text agrees with its href, and (Python) every `[project.urls]` entry matches `git remote origin` | the file inside the tarball is not lying | "the page users land on from an advisory is correct" |
| — | **Gate honesty** (`scripts/check-gate-honesty.sh`): no CI step suffixed `\|\| true` outside a dated allowlist, and every gate `verify.sh` runs appears in THIS table | the catalog cannot drift from the gates, and a check cannot be made unfailable | "a green that was never evidence" |
| — | **Corpus integrity** (`scripts/check-corpus-integrity.sh`): no corpus file is an HTTP error body or a stub, no corpus root is a symlink, denominator reported | detection claims rest on data that is actually data | "the corpus is real" |
| — | **Pre-publish artifact** (`scripts/check-artifact.sh`): builds the real tarball/wheel, runs the shipped-docs gate against the EXTRACTED artifact, checks shipped metadata against `git remote origin`, installs it and exercises both entry points, and (Python) asserts py.typed ⇔ `Typing :: Typed` bidirectionally and that the sdist excludes actually hold | what ships is what was checked | **"the registry page and the tarball are not the worktree"** |
| — | **Published claims** (`published-claims.json`, checked by G15): every enforcement claim and published figure in README.md must name an existing file that enforces it, must declare whether that file is in the GATED run, and must still appear in the README | a figure nobody can reproduce, and a "locked" gate that does not exist, both fail | **"claims of enforcement are checked, not trusted"** |

**Two standing regression tests run as part of G3** (no separate gate number — they're normal test files, automatically enforced whenever `vitest run` runs):
- `tests/redos-safety.test.ts` — extracts every regex pattern in `src/` and stress-tests each against a fixed adversarial seed corpus, so a new catastrophic-backtracking regex fails the suite immediately instead of shipping and being found later by a manual sweep (v4.32.5's fix batch found 43 of these the hard way).
- `tests/decode-variants.test.ts`'s content-length consistency check — asserts `decode-variants.ts`'s input cap is never smaller than any guard's own `maxContentLength` default, closing the specific silent-bypass bug class a v4.32.5 pre-merge review caught.

### Freshness (G10 + the weekly scan)

`RESEARCH_LOG.md` is the append-only audit trail (never deleted — deleting it would
remove the evidence, not the staleness). Currency is enforced two ways:

- **G10 (per-push, machine-objective):** `check-freshness.py` fails the build once any
  `checkedAt`/`lastFullScan` in `freshness.json` is older than the TTL. You cannot keep
  pushing on stale research — you must re-scan and bump the dates first.
- **Weekly cron (`.github/workflows/freshness.yml`):** runs the checker with `--links`
  (source link-rot) and, when the cadence lapses or a link dies, opens a *Freshness
  re-check due* issue. The **relevance judgment of new research is a human/LLM step** the
  issue triggers — a script verifies recency and link liveness, not what's "important."

G3, G4 and G5 run together in one `vitest run --coverage` (regression, parity, and probe
assertions live in the suite: `tests/adversarial/wildchat-regression.test.ts`,
`tests/adversarial/adversarial-benchmark.test.ts` (recall ratchet), `tests/parity.test.ts`,
`tests/benign-context.test.ts`). G9 runs `diff-cover` on the lcov report. The two-sided
regression means a change fails if it raises false positives **or** lowers detection.

## How each recurring concern is now enforced, not remembered

- **"Is the research current as of <date>?"** → every change that cites a threat or
  technique adds a dated entry to [`RESEARCH_LOG.md`](./RESEARCH_LOG.md) with the
  queries run, source **links**, and an explicit *as-of* date. No source, no claim.
- **"Are we breaking the previous version?"** → G3 (suite) + G5 (locked WildChat
  baseline + bypass probe). A change that raises the FP rate or opens an escape
  hatch fails the build.
- **"Are we making numbers up?"** → every number in a CHANGELOG or RESULTS doc is
  produced by a committed script (G5/G8). The pipeline regenerates them. "Before"
  numbers are measured against the prior tag, not estimated.
- **"Do consumers know what changed?"** → G7 (CHANGELOG) + a per-release
  `RESULTS-v<version>.md` linked from it.
- **"New code without tests?"** → G6 fails the push.

## Release flow

```
1. Make the change + its tests.
2. Add a RESEARCH_LOG.md entry if any external claim/threat is involved.
3. Bump version (package.json) + update CHANGELOG.md (top entry == new version).
4. Write tests/adversarial/RESULTS-v<version>.md (numbers from a real run).
5. If a baseline intentionally moves, update baseline.json + justify it in RESULTS.
6. bash scripts/release.sh          # see below — do NOT tag by hand
```

**Steps 1-5 are preparation; step 6 is the whole release.** `scripts/release.sh`
runs preflight, pushes, WAITS for CI to go green, tags, cuts the release, then
polls with a real `npm install` and probes the installed artifact before telling
you that advisories may be published.

This block previously ended with a hand-rolled `git tag … && git push …`, which
is exactly what happened during 4.32.8: a release was cut before anyone confirmed
the publish pipeline worked, and for a period the exploit was public with no
installable fix. A registry HTTP 200 and a green workflow conclusion are both
*proxies*; only an install is evidence. If you find yourself tagging by hand,
that is the failure mode, not a shortcut.

(`git lfs push origin main` if fixtures changed — release.sh does not cover LFS.)

## Overrides (use sparingly, and say why in the commit)

- `ALLOW_NO_TESTS=1 npm run verify` — pure refactor/doc change with no behavior delta.
- Moving a baseline (G5) requires a matching `RESULTS-v<version>.md` justification.
