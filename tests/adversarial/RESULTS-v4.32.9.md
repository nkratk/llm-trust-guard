# Adversarial Benchmark Results — v4.32.9

> **Republish of the v4.32.8 security fix.** v4.32.8 was tagged and released but its publish workflow failed, so it never reached the npm registry. The shipped content of this release is identical to what 4.32.8 would have published — verified by diff, see below — so the full evidence package recorded in [RESULTS-v4.32.8.md](RESULTS-v4.32.8.md) applies unchanged and is not restated here.

Run date: 2026-12-25
Engine: node v22.16.0 arm64 (CI additionally covers 20.x and 22.x on x64)

---

## Why 4.32.8 did not publish

The publish workflow runs the same verification gate as CI, and that gate failed on the runner for reasons invisible on the development machine:

1. **G14 (publishing identity) failed in CI.** The gate reads local git config; a CI runner has none configured. It was written for a developer machine and wired into a pipeline that also runs it. It now skips under CI.
2. **The anchored ReDoS sweep's ratio branch reused a noise floor calibrated for a different probe size.** `MIN_SMALL_MS` (5ms) was tuned for the prefix-free sweep's 6000/24000 reps; the anchored sweep runs at 3000/12000, where genuine quadratics read 3–15ms. The floor therefore sat *inside* the signal range and discarded its lower half engine-dependently — an `input-sanitizer` pattern reading 3.2ms@3000 with a clean 14.9× ratio was invisible on arm64 and flagged on the x64 runner, failing the publish gate as an unbaselined finding. Verified genuinely quadratic: 3.2ms@3000, 47.6ms@12000, 206.6ms@25000. The branch now uses the measurement-derived `ANCHOR_SUSPICION_MS` (1.0ms).
3. **The same floor broke the pinned canary on Node 20.20.2** (3.1ms@500 → 44.4ms@2000, a 14.3× ratio neither branch could see). One bug, two symptoms.
4. **The ratchet failed in the wrong direction.** "Baselined but no longer flagged" is never a regression — the pattern is either fixed or not super-linear on that engine — and Node 20 and Node 22 do not flag identical sets. It now warns; only "flagged but not baselined" still fails.

All four were found by CI, not by local verification. Single-machine, single-engine testing could not have found them, which is the prefix-free-seed lesson one level up.

## Why the 4.32.8 evidence carries over

`git diff --name-only v4.32.8..HEAD` is exactly three files: `scripts/check-identity.sh`, `tests/redos-safety.test.ts`, `tests/redos-anchored-baseline.json`. The packed tarball contains **95 files and zero entries under `scripts/` or `tests/`** (`package.json` `files` whitelists `dist`, `README.md`, `LICENSE`, `CONTRIBUTING.md`, `SECURITY.md`, `CHANGELOG.md`). The shipped runtime content is therefore unchanged, and the 1,188-threat corpus comparison and ~440,000 per-pattern differential cases recorded for 4.32.8 apply to this release without rerunning.

## Version record

`v4.32.8` exists as a git tag and a GitHub release and was never published to npm. The tag has deliberately **not** been moved or deleted: this project's claims rest on every published version being an immutable, auditable artifact, and mutating a version ref mid-disclosure would contradict that and read as concealment. 4.32.8 is simply a version that exists in git and never existed on the registry.

## Remaining limitations

Unchanged from 4.32.8 — see its RESULTS doc and the "Remaining risk" section of GHSA-86cx-rv98-j3g4. The baseline is now 18 entries rather than 17, the added entry being the `input-sanitizer` pattern described above; its measured cost is in the same band as the rest (~0.2s at 25,000 characters).
