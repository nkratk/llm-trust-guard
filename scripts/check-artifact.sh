#!/usr/bin/env bash
#
# Pre-publish artifact gate — assert the THING THAT SHIPS, not the worktree.
#
# WHY THIS EXISTS. Every other gate in this repo inspects the working tree. What
# reaches the outside world is the tarball, and the two are not the same object.
# Four defects already reached, or nearly reached, consumers through that gap:
#
#   * A README inside the published tarball described its own security fix as
#     "Unreleased". The repo README was correct at the time it was checked; the
#     one that shipped was not. G15 checks the repo file — this checks the
#     shipped one.
#   * The Python sibling shipped the `Typing :: Typed` classifier with no
#     py.typed marker, so under PEP 561 every consumer's type checker silently
#     ignored every annotation. Metadata claimed a property the artifact lacked.
#   * All three PyPI project URLs 404'd — wrong account and wrong repo name — on
#     the page users reach from a security advisory.
#   * The ESM build was once default-only, so `import { X } from "llm-trust-guard"`
#     threw for every consumer while every test passed, because the tests import
#     relative paths and never exercised the package entry point.
#
# The common shape: a property that only exists once the artifact is built, and
# is therefore invisible to source-level checks no matter how many we add.
#
# WHERE THIS RUNS. release.sh preflight (before the push that makes a fix public)
# and the CI verify job. NOT local pre-push: it builds and installs, which costs
# ~60-90s, and verify.sh already sits near its budget. The CI copy keeps it
# watched on every push so it cannot rot until release day.
#
# WHAT THIS DELIBERATELY DOES NOT ASSERT, so it stays alive:
#   - the full file manifest, or a file COUNT. That is a ratchet that fires on
#     every legitimately added module, and it would be bypassed within three
#     releases (rule 7).
#   - file sizes or minified-content diffs. Build output changes for a hundred
#     innocent reasons.
#   - content denylists. The hook exists below with an EMPTY list: the one known
#     candidate (evil.com literals in CompressionDetector's reference corpus) is
#     legitimate detection data the guard needs at runtime, so a denylist today
#     would either land red or ship pre-neutered.
#
# Usage:  bash scripts/check-artifact.sh
set -uo pipefail
cd "$(git rev-parse --show-toplevel)"

for tool in node npm tar grep; do
  command -v "$tool" >/dev/null 2>&1 || { echo "  ✗ required tool missing: $tool"; exit 1; }
done

FAIL=0
err() { printf '  ✗ %s\n' "$*"; FAIL=1; }
ok()  { printf '  ✓ %s\n' "$*"; }

REPO_VERSION="$(node -p "require('./package.json').version")"
PKG_NAME="$(node -p "require('./package.json').name")"
ORIGIN="$(git remote get-url origin 2>/dev/null | sed -E 's#(\.git)?$##; s#^git@github\.com:#https://github.com/#')"

TMP="$(mktemp -d)"; trap 'rm -rf "$TMP"' EXIT

# ── 1. build the REAL tarball ────────────────────────────────────────────────
# `npm pack --dry-run` lists names only; it cannot catch wrong CONTENTS, which is
# the entire failure class here.
echo "  · packing $PKG_NAME@$REPO_VERSION"
TARBALL="$(cd "$TMP" && npm pack "$OLDPWD" --silent 2>/dev/null | tail -1)"
[ -n "$TARBALL" ] && [ -f "$TMP/$TARBALL" ] || { echo "  ✗ npm pack produced no tarball"; exit 1; }
mkdir -p "$TMP/x" && tar -xzf "$TMP/$TARBALL" -C "$TMP/x" --strip-components=1
[ -f "$TMP/x/package.json" ] || { echo "  ✗ extracted tarball has no package.json"; exit 1; }
ok "packed and extracted ($(wc -c < "$TMP/$TARBALL" | tr -d ' ') bytes)"

# ── 2. the SHIPPED docs, via the existing gate (rule 5: extend, don't duplicate)
echo "  · shipped documentation:"
if [ -f "$TMP/x/README.md" ]; then
  ( EXPECTED_ORIGIN="$ORIGIN" bash scripts/check-shipped-docs.sh --root "$TMP/x" 2>&1 | sed 's/^/    /' ) || err "the SHIPPED README/CHANGELOG failed the documentation gate"
else
  err "no README.md inside the tarball — consumers and the npm page get nothing"
fi

# ── 3. shipped metadata ──────────────────────────────────────────────────────
SHIPPED_VERSION="$(node -p "require('$TMP/x/package.json').version" 2>/dev/null)"
if [ "$SHIPPED_VERSION" = "$REPO_VERSION" ]; then
  ok "shipped package.json version matches the repo ($REPO_VERSION)"
else
  err "shipped version is $SHIPPED_VERSION but the repo says $REPO_VERSION"
fi

SHIPPED_REPO="$(node -p "((require('$TMP/x/package.json').repository)||{}).url||''" 2>/dev/null | sed -E 's#^git\+##; s#(\.git)?$##')"
case "$ORIGIN" in *github.com*) ;; *) ORIGIN="" ;; esac   # a local/mirror clone cannot answer this
if [ -z "$ORIGIN" ]; then
  echo "    · origin is absent or not a GitHub remote — cannot judge the shipped repository URL, skipping"
elif [ "$SHIPPED_REPO" = "$ORIGIN" ]; then
  ok "shipped repository.url matches origin ($ORIGIN)"
else
  err "shipped repository.url is '$SHIPPED_REPO' but origin is '$ORIGIN'"
  echo "      This is the link users follow from the registry page to report a"
  echo "      vulnerability. The Python sibling shipped three of these 404ing."
fi

# ── 4. INSTALL AND EXERCISE — the assertion that subsumes file-presence checks ─
# A broken `files` allowlist, a missing dist, a malformed `exports` map and a
# default-only ESM build all fail here and nowhere else.
echo "  · installing the tarball into a scratch project"
( cd "$TMP" && mkdir -p app && cd app && npm init -y >/dev/null 2>&1 && npm install "../$TARBALL" --silent --no-audit --no-fund >/dev/null 2>&1 ) \
  || { err "npm install of the tarball FAILED — consumers cannot install this"; echo "  · examined: 1 tarball"; exit 1; }

SENTINELS="TrustGuard InputSanitizer CodeExecutionGuard EncodingDetector"
cat > "$TMP/app/probe.cjs" <<PROBE
const pkg = require("$PKG_NAME");
const meta = require("$PKG_NAME/package.json");
const missing = "$SENTINELS".split(" ").filter((n) => typeof pkg[n] === "undefined");
if (meta.version !== "$REPO_VERSION") { console.log("VERSION_MISMATCH " + meta.version); process.exit(1); }
if (missing.length) { console.log("CJS_MISSING " + missing.join(",")); process.exit(1); }
console.log("CJS_OK");
PROBE
CJS="$(cd "$TMP/app" && node probe.cjs 2>&1 | tail -1)"
[ "$CJS" = "CJS_OK" ] && ok "require() resolves and exposes the sentinel guards" \
                      || err "CommonJS entry point is broken: $CJS"

cat > "$TMP/app/probe.mjs" <<PROBE
import * as pkg from "$PKG_NAME";
const missing = "$SENTINELS".split(" ").filter((n) => typeof pkg[n] === "undefined");
if (missing.length) { console.log("ESM_MISSING " + missing.join(",")); process.exit(1); }
console.log("ESM_OK");
PROBE
ESM="$(cd "$TMP/app" && node probe.mjs 2>&1 | tail -1)"
[ "$ESM" = "ESM_OK" ] && ok "import resolves NAMED exports (the default-only regression)" \
                      || err "ESM entry point is broken: $ESM"

# ── 5. content denylist hook — intentionally EMPTY ───────────────────────────
# Populate as literal cleanups land. Empty costs nothing and is ready; a
# pre-populated list today would land red on legitimate detection fixtures.
DENY=""
DENY_HITS=0
if [ -n "$DENY" ]; then
  while IFS= read -r needle; do
    [ -z "$needle" ] && continue
    if grep -rqF "$needle" "$TMP/x" 2>/dev/null; then
      DENY_HITS=$((DENY_HITS + 1)); err "shipped artifact contains denied literal: $needle"
    fi
  done <<EOF
$(printf '%s\n' "$DENY")
EOF
fi

# ── Anti-vacuity ─────────────────────────────────────────────────────────────
echo "  · examined: 1 tarball, 2 entry points, $(ls "$TMP/x" | wc -l | tr -d ' ') top-level path(s), $DENY_HITS denied literal(s)"
[ "$FAIL" = "0" ] && ok "the artifact that would ship is installable and self-consistent"

exit $FAIL
