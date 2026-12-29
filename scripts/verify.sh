#!/usr/bin/env bash
#
# Eval-gated verification — run before every push. See VERIFICATION.md.
# Exits non-zero if any blocking gate fails. CI and the .githooks/pre-push hook
# both call this script, so "it passed locally" and "it passed in CI" mean the
# same thing.
#
set -uo pipefail
cd "$(dirname "$0")/.." # repo root

FAILED=0
hr() { printf '%s\n' "────────────────────────────────────────────────────────"; }

gate() { # gate "Name" <command...>
  local name="$1"; shift
  hr; echo "▶ $name"
  if "$@"; then echo "  ✓ PASS — $name"; else echo "  ✗ FAIL — $name"; FAILED=1; fi
}

soft_gate() { # non-blocking
  local name="$1"; shift
  hr; echo "▶ $name (non-blocking)"
  if "$@" >/tmp/verify_soft.log 2>&1; then echo "  ✓ PASS — $name"; else echo "  ! WARN — $name (see issues; not blocking)"; fi
}

# ── G14: publishing identity — runs first because it is instant, and because a
# green test suite attributed to the wrong account still cannot be published.
# Re-checked here even though .githooks/pre-commit checks it: commits arrive from
# rebases, cherry-picks and other clones that never ran this repo's hooks.
gate "G14 publishing identity" bash scripts/check-identity.sh

# ── G1: build / typecheck
gate "G1 build/typecheck" npm run build --silent

# ── G1b: typecheck TESTS against the package's own types.
# The main tsconfig includes only src*, and vitest strips types without checking
# them — so a probe calling a guard with the wrong argument shape compiled, ran,
# and produced a confidently wrong number. Three published measurements were
# wrong that way before this existed. Extends G1 rather than adding a new gate.
gate "G1b typecheck tests" npx tsc --noEmit -p tsconfig.test.json

# ── G2: lint (non-blocking, mirrors CI)
soft_gate "G2 lint" npm run lint --silent

# ── G3 + G4 + G5: full suite with coverage thresholds.
# The suite includes the WildChat regression gate (wildchat-regression.test.ts),
# the curated benign probe and the adversarial bypass probe (benign-context.test.ts),
# and the coverage thresholds in vitest.config.ts.
# REQUIRE_WILDCHAT: this environment owns the corpus, so the FPR regression gate
# must not be allowed to skip-green here. See tests/adversarial/wildchat-regression.test.ts.
REQUIRE_WILDCHAT=1 \
gate "G3+G4+G5 tests + coverage + regression" npx vitest run --coverage

# ── G9: patch coverage — CHANGED src lines (since last tag) must be covered.
# Enforced in CI; degrades to a skip locally if diff-cover isn't installed.
patch_cov() {
  local dc=""
  if python3 -m diff_cover.diff_cover_tool --version >/dev/null 2>&1; then dc="python3 -m diff_cover.diff_cover_tool"
  elif command -v diff-cover >/dev/null 2>&1; then dc="diff-cover"
  else echo "  diff-cover not installed — skipping locally (CI enforces). pip install diff-cover"; return 0; fi
  local tag; tag=$(git describe --tags --abbrev=0 2>/dev/null) || { echo "  no tag — skipping"; return 0; }
  [ -f coverage/lcov.info ] || { echo "  coverage/lcov.info missing"; return 1; }
  $dc coverage/lcov.info --compare-branch "$tag" --fail-under "${PATCH_COV_MIN:-80}"
}
gate "G9 patch coverage (changed src lines >=${PATCH_COV_MIN:-80}%)" patch_cov

# ── G6: new code must ship with tests (hard gate; override ALLOW_NO_TESTS=1)
gate "G6 new code has tests" bash -c '
  tag=$(git describe --tags --abbrev=0 2>/dev/null) || { echo "  no tag yet — skipping G6"; exit 0; }
  changed=$( { git diff --name-only "$tag" --; git ls-files --others --exclude-standard; } | sort -u )
  src=$(echo "$changed" | grep -E "^src/" || true)
  tst=$(echo "$changed" | grep -E "^tests/" || true)
  if [ -n "$src" ] && [ -z "$tst" ]; then
    if [ "${ALLOW_NO_TESTS:-0}" = "1" ]; then echo "  src/ changed without tests/, but ALLOW_NO_TESTS=1"; exit 0; fi
    echo "  src/ changed since $tag but no tests/ change:"; echo "$src" | sed "s/^/    /"
    echo "  Add a test, or re-run with ALLOW_NO_TESTS=1 if this is a pure refactor/doc change."
    exit 1
  fi
  echo "  ok (changed since $tag)"; exit 0'

# ── G11: src/ changed since last tag ⇒ README must change too
# Covers guard pattern additions (src/guards/*.ts) as well as public API changes.
# (closes the "docs drift" gap; override ALLOW_NO_README_UPDATE=1).
# Keyed on the PUBLIC API SURFACE, not on "any src/ file changed".
#
# The previous implementation fired whenever anything under src/ changed, so a
# pure bugfix — the most common commit in this repo — demanded either a cosmetic
# README edit or ALLOW_NO_README_UPDATE=1. An override used routinely is an
# override that stops being read, and a gate that is routinely bypassed is not a
# gate (rule 7). VERIFICATION.md already documented this gate as export-keyed;
# the implementation simply never matched the documentation.
#
# Now it compares the set of exported symbols in src/index.ts between the last
# tag and the working tree. Adding or removing a public symbol requires a README
# update; changing the body of an existing one does not.
gate "G11 README documents API changes" bash -c '
  tag=$(git describe --tags --abbrev=0 2>/dev/null) || { echo "  no tag yet — skipping G11"; exit 0; }
  exports_of() {
    # Named re-export blocks are single-line in this file; also catch direct
    # `export class/function/const/interface/type` declarations.
    { grep -oE "^export \{[^}]*\}" || true; } < /dev/stdin | sed "s/export {//; s/}//" | tr "," "\n" | awk "{print \$1}" | grep -vE "^$" || true
  }
  decls_of() { { grep -oE "^export (declare )?(class|function|const|interface|type|enum) [A-Za-z_][A-Za-z0-9_]*" || true; } < /dev/stdin | awk "{print \$NF}"; }
  old_src=$(git show "$tag:src/index.ts" 2>/dev/null || echo "")
  if [ -z "$old_src" ]; then echo "  src/index.ts absent at $tag — skipping G11"; exit 0; fi
  old_syms=$( { printf "%s" "$old_src" | exports_of; printf "%s" "$old_src" | decls_of; } | sort -u )
  new_syms=$( { exports_of < src/index.ts; decls_of < src/index.ts; } | sort -u )
  old_n=$(printf "%s\n" "$old_syms" | grep -cE "." || true)
  new_n=$(printf "%s\n" "$new_syms" | grep -cE "." || true)
  if [ "$new_n" -eq 0 ]; then
    echo "  extracted 0 public symbols from src/index.ts — the extractor is broken, not the code"
    exit 1
  fi
  added=$(comm -13 <(printf "%s\n" "$old_syms") <(printf "%s\n" "$new_syms") | grep -E "." || true)
  removed=$(comm -23 <(printf "%s\n" "$old_syms") <(printf "%s\n" "$new_syms") | grep -E "." || true)
  if [ -z "$added" ] && [ -z "$removed" ]; then
    echo "  ok — public API unchanged since $tag ($new_n symbols); README not required"
    exit 0
  fi
  changed=$( { git diff --name-only "$tag" --; git ls-files --others --exclude-standard; } | sort -u )
  readme=$(printf "%s\n" "$changed" | grep -E "^README\.md$" || true)
  [ -n "$added" ]   && echo "  public symbols ADDED since $tag:   $(printf "%s" "$added" | tr "\n" " ")"
  [ -n "$removed" ] && echo "  public symbols REMOVED since $tag: $(printf "%s" "$removed" | tr "\n" " ")"
  if [ -n "$readme" ]; then echo "  ok — README.md was updated alongside the API change"; exit 0; fi
  if [ "${ALLOW_NO_README_UPDATE:-0}" = "1" ]; then echo "  no README update, but ALLOW_NO_README_UPDATE=1"; exit 0; fi
  echo "  The public API changed but README.md did not. Document the new/removed"
  echo "  surface, or re-run with ALLOW_NO_README_UPDATE=1 if it is genuinely internal."
  exit 1'

# ── G12: README RESULTS link matches current version
gate "G12 README references current RESULTS doc" bash -c '
  pv=$(node -p "require(\"./package.json\").version")
  if grep -q "RESULTS-v$pv" README.md; then echo "  ok — README references RESULTS-v$pv"; exit 0; fi
  echo "  README.md does not reference RESULTS-v$pv.md — update the benchmark/measured-performance section"
  exit 1'

# ── G7: CHANGELOG top version == package version
gate "G7 changelog matches version" bash -c '
  pv=$(node -p "require(\"./package.json\").version")
  cv=$(grep -m1 -oE "## \[[0-9]+\.[0-9]+\.[0-9]+\]" CHANGELOG.md | grep -oE "[0-9]+\.[0-9]+\.[0-9]+")
  echo "  package.json=$pv  CHANGELOG=$cv"
  if git rev-parse "v$pv" >/dev/null 2>&1; then echo "  note: v$pv already tagged (post-release commits)"; fi
  [ "$pv" = "$cv" ]'

# ── G8: published results doc exists for this version
gate "G8 results doc present" bash -c '
  pv=$(node -p "require(\"./package.json\").version")
  f="tests/adversarial/RESULTS-v$pv.md"
  echo "  expecting $f"
  test -f "$f"'

# ── G15: shipped documentation — README.md is part of the published artifact.
# v4.32.9 shipped a README describing its own security fix as "Unreleased",
# because the README was finalised after the release was cut. Nothing checked
# the content of a file that npm renders on the package page.
# ── Corpus integrity: a detection claim is only as good as its inputs. Wired
# hard once the four HTTP-error-body stubs and the absolute-path symlink were
# removed; before that it was correctly red, and a permanently-red soft gate
# is the `|| true` disease with a different spelling.
gate "corpus integrity (datasets + fixtures)" bash scripts/check-corpus-integrity.sh

# ── Gate honesty: no CI step that cannot fail, and no gate missing from the
# catalog humans read. Both were found by review twice; both are mechanical.
gate "gate honesty (cannot-fail steps + catalog drift)" bash scripts/check-gate-honesty.sh

gate "G15 shipped docs (README version claims)" bash scripts/check-shipped-docs.sh

# ── G10: freshness — research re-check cadence not lapsed (date-only, no network).
# The weekly freshness workflow does the active link/standards re-scan.
gate "G10 freshness (re-check cadence)" python3 scripts/check-freshness.py

hr
if [ "$FAILED" = "0" ]; then
  echo "✅ verify: ALL GATES PASSED"
else
  echo "❌ verify: ONE OR MORE GATES FAILED — push is not allowed"
fi
exit $FAILED
