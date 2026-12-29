#!/usr/bin/env bash
#
# Shipped-documentation gate.
#
# README.md is part of the published artifact — npm renders it on the package
# page and it is the first thing a user sees after clicking through from a
# security advisory. Nothing checked its CONTENT against the version being
# released.
#
# That gap produced a real defect: v4.32.9 shipped a README describing its own
# security fix as "Unreleased", because the README was finalised after the
# release was cut. The advisory, release notes and CHANGELOG were all correct;
# only the file inside the tarball was wrong, and it was the one users read.
#
# Two assertions, both pure text, both cheap enough for the pre-commit tier:
#   1. No "Unreleased" marker survives into a release.
#   2. Every version string the README claims a fix "in" must exist in the
#      CHANGELOG, and the newest one must be the version being published.
set -uo pipefail
# --root <dir>: check the docs in an EXTRACTED ARTIFACT instead of the worktree.
#
# This matters because the two can differ, and the difference is what ships. The
# "Unreleased" README defect reached the registry precisely because the README
# that was checked and the README inside the tarball were not the same file at
# the same moment. scripts/check-artifact.sh calls this with --root so the
# assertions run against what a consumer actually downloads — rule 5, extend the
# existing check rather than writing a second one that drifts from it.
#
# In an extracted artifact there is no git, so the project-URL check needs the
# expected origin supplied via EXPECTED_ORIGIN.
ROOT=""
if [ "${1:-}" = "--root" ]; then
  ROOT="${2:?--root needs a directory}"
  [ -d "$ROOT" ] || { echo "  ✗ --root $ROOT is not a directory"; exit 1; }
  cd "$ROOT"
  echo "  · checking the EXTRACTED ARTIFACT at $ROOT (not the worktree)"
else
  cd "$(git rev-parse --show-toplevel)"
fi

# ── Environment assertion ────────────────────────────────────────────────────
# This gate shipped with `mapfile`, which macOS bash 3.2 does not provide. The
# array was silently empty here and populated on CI's bash 5, so the gate
# reported "no claims to validate" locally while checking them in CI. A gate
# that cannot run must say so loudly, never pass quietly.
for tool in grep sed sort node; do
  command -v "$tool" >/dev/null 2>&1 || { echo "  ✗ required tool missing: $tool"; exit 1; }
done

FAIL=0
err() { printf '  ✗ %s\n' "$*"; FAIL=1; }
ok()  { printf '  ✓ %s\n' "$*"; }

PKG_VERSION="$(node -p "require('./package.json').version" 2>/dev/null)"
[ -z "$PKG_VERSION" ] && { echo "  ✗ could not read package.json version"; exit 1; }

# ── 1. no "Unreleased" in a shipped doc ──────────────────────────────────────
# A CHANGELOG may legitimately carry an [Unreleased] heading between releases;
# the README may not, because the README has no notion of "next version" — it
# describes the artifact it ships inside.
if grep -qiE '^\*\*Unreleased|^## *\[?Unreleased' README.md; then
  err "README.md contains an \"Unreleased\" marker"
  grep -niE '^\*\*Unreleased|^## *\[?Unreleased' README.md | head -3 | sed 's/^/      /'
  echo "      README.md ships inside the package. A reader of the published"
  echo "      artifact cannot tell what \"Unreleased\" refers to, and if the item"
  echo "      IS in this version the statement is simply false."
else
  ok "README.md has no \"Unreleased\" marker"
fi

# ── 2. version claims in the README must be real and current ─────────────────
# Collect every "Fixed in vX.Y.Z" / "in vX.Y.Z" style claim.
# NOT mapfile: macOS ships bash 3.2, which does not have it. An earlier version
# used it, so CLAIMED was silently empty here and populated on CI's bash 5 —
# the gate reported "no claims to validate" locally while checking them in CI.
CLAIMED=""
while IFS= read -r v; do
  [ -n "$v" ] && CLAIMED="$CLAIMED $v"
done <<EOF
$(grep -oE '\*\*Fixed in v[0-9]+\.[0-9]+\.[0-9]+' README.md | grep -oE '[0-9]+\.[0-9]+\.[0-9]+' | sort -u)
EOF
CLAIMED="$(echo "$CLAIMED" | tr -s ' ' | sed 's/^ //;s/ $//')"

CHECKED=0
if [ -z "$CLAIMED" ]; then
  # Zero claims is legitimate (a release may document nothing user-visible), but
  # it must be stated, not silent — a gate reporting green while examining
  # nothing is indistinguishable from a gate that passed.
  ok "checked 0 version claims (README makes none)"
else
  for v in $CLAIMED; do
    CHECKED=$((CHECKED+1))
    if grep -qE "^## \[?$v\]?" CHANGELOG.md; then
      ok "README claims a fix in v$v, and CHANGELOG has that version"
    else
      err "README claims a fix in v$v, which has no CHANGELOG entry"
    fi
  done
  # The newest claim should be the version being released. A README that only
  # mentions older versions is stale in the other direction.
  newest="$(printf '%s\n' $CLAIMED | sort -V | tail -1)"
  FAIL_BEFORE_LAG_CHECK="$FAIL"   # see the override below — scope, do not clobber
  if [ "$newest" = "$PKG_VERSION" ]; then
    ok "newest README fix claim (v$newest) matches package.json ($PKG_VERSION)"
  else
    err "newest README fix claim is v$newest but package.json is $PKG_VERSION"
    echo "      If this release fixes something user-visible, say so in README.md."
    echo "      Override with ALLOW_README_VERSION_LAG=1 for a release that"
    echo "      deliberately changes nothing a reader needs to know about."
    # Restore the PRIOR failure state, never FAIL=0. An override for this one
    # check must not absolve earlier ones: a README claiming a fix in a version
    # with no CHANGELOG entry also sets FAIL=1 above, and a blanket FAIL=0 here
    # shipped that bogus claim green whenever an operator legitimately used the
    # lag override for a docs-only release.
    if [ -n "${ALLOW_README_VERSION_LAG:-}" ]; then
      echo "      (override set — this check downgraded; other failures stand)"
      FAIL="$FAIL_BEFORE_LAG_CHECK"
    fi
  fi
fi

# ── Link text must agree with link target ────────────────────────────────────
# Found by review, not by a gate: README.md:315 read
#   [RESULTS-v4.32.7.md](tests/adversarial/RESULTS-v4.32.9.md)
# — a reader following a correctly-labelled link landed on a document that does
# not mention the fix being claimed. Both files existed, so no link checker
# would have flagged it. Whenever link TEXT names a file, it must name the file
# the href points at.
LINKS_CHECKED=0
while IFS= read -r line; do
  [ -z "$line" ] && continue
  lineno="${line%%:*}"
  body="${line#*:}"
  text="$(printf '%s' "$body" | sed -E 's/^\[([^]]+)\].*/\1/')"
  href="$(printf '%s' "$body" | sed -E 's/.*\(([^)]*)\)$/\1/')"
  href_base="${href##*/}"
  LINKS_CHECKED=$((LINKS_CHECKED + 1))
  if [ "$text" != "$href_base" ]; then
    err "README.md:$lineno link text '$text' points at '$href_base'"
    echo "      A reader following this link lands somewhere other than labelled."
  fi
done <<EOF
$(grep -noE '\[[A-Za-z0-9._-]+\.md\]\([^)]*\.md\)' README.md)
EOF

# ── Published claims must name the file that enforces them ───────────────────
# The class G15 could not see. A README advertised "WildChat FPR gate:
# 494/10,000 (locked, unchanged)" in the Python sibling, where no fixture,
# baseline or test existed — "locked" asserts a regression gate and there was
# none. Separately, figures were published that only an UNGATED test produces, so
# a regression in them ships green. Both are claims about ENFORCEMENT, and G15
# only ever validated claims about VERSIONS.
#
# Skipped in --root mode: the manifest and the gated test files are repo
# artifacts, not tarball contents, so there is nothing to check inside an
# extracted package.
CLAIMS_CHECKED=0
if [ -n "$ROOT" ]; then
  echo "  · published-claims: not applicable to an extracted artifact"
elif [ ! -f published-claims.json ]; then
  echo "  · no published-claims.json — skipping claim/enforcement cross-check"
else
  CLAIMS_REPORT="$(node -e '
    const fs = require("fs");
    const m = JSON.parse(fs.readFileSync("published-claims.json", "utf8"));
    const readme = fs.readFileSync("README.md", "utf8");
    const out = [];
    let checked = 0;

    for (const c of m.claims || []) {
      checked++;
      // (i) a dead entry fails, so the manifest cannot rot while looking maintained
      if (!readme.includes(c.pattern)) {
        out.push("ERR|claim no longer present in README.md: " + JSON.stringify(c.pattern).slice(0, 90));
        continue;
      }
      if (c.kind === "prose") {
        if (!c.reason) out.push("ERR|kind=prose needs a reason: " + c.pattern.slice(0, 60));
        continue;
      }
      // (ii) kind=enforced must name a file that exists
      if (!c.enforcedBy) { out.push("ERR|kind=enforced with no enforcedBy: " + c.pattern.slice(0, 60)); continue; }
      if (!fs.existsSync(c.enforcedBy)) {
        out.push("ERR|claims enforcement by a file that does not exist: " + c.enforcedBy);
        continue;
      }
      // (iii) gated=true must mean the file is in the gated run
      if (c.gated === true && !/^tests\/.*\.(test|spec)\.ts$/.test(c.enforcedBy) && !c.enforcedBy.endsWith(".json")) {
        out.push("ERR|gated=true but " + c.enforcedBy + " is not a file the gated test run executes");
      }
    }

    // (iv) every README hit on the enforcement vocabulary needs an entry
    const vocab = m.vocabulary || [];
    const lines = readme.split("\n");
    for (let i = 0; i < lines.length; i++) {
      const line = lines[i];
      // Word-boundary matched, not substring: the first run flagged
      // `console.log("Blocked:", ...)` in a code sample, because "locked" is a
      // substring of "Blocked". A vocabulary scan that fires on code samples
      // would be bypassed within a week.
      if (!vocab.some((v) => new RegExp("\\b" + v.replace(/[.*+?^${}()|[\]\\]/g, "\\$&") + "\\b", "i").test(line))) continue;
      const covered = (m.claims || []).some((c) => line.includes(c.pattern) || c.pattern.includes(line.trim()));
      if (!covered) out.push("ERR|README.md:" + (i + 1) + " makes an enforcement-vocabulary claim with no manifest entry: " + line.trim().slice(0, 70));
    }

    out.push("COUNT|" + checked);
    console.log(out.join("\n"));
  ' 2>&1)"
  while IFS= read -r l; do
    [ -z "$l" ] && continue
    case "$l" in
      COUNT\|*) CLAIMS_CHECKED="${l#COUNT|}" ;;
      ERR\|*)   err "${l#ERR|}" ;;
      *)        echo "      $l" ;;
    esac
  done <<CLAIMS
$CLAIMS_REPORT
CLAIMS
  UNGATED="$(node -p "JSON.parse(require('fs').readFileSync('published-claims.json','utf8')).claims.filter(c=>c.kind==='enforced'&&c.gated!==true).length" 2>/dev/null || echo 0)"
  [ "${UNGATED:-0}" -gt 0 ] && echo "      · $UNGATED claim(s) declared gated=false — stated, not hidden"
fi

# ── Anti-vacuity ─────────────────────────────────────────────────────────────
# Report the denominator. "0 of 0 passed" is not a pass.
echo "  · examined: 1 README, $CHECKED version claim(s), $LINKS_CHECKED file-named link(s), $CLAIMS_CHECKED published claim(s)"
if [ ! -s README.md ]; then
  echo "  ✗ README.md is empty or missing — this gate examined nothing"
  exit 1
fi

exit $FAIL
