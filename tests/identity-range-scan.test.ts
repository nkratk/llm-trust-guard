import { describe, it, expect } from "vitest";
import { execFileSync } from "child_process";
import * as fs from "fs";
import * as os from "os";
import * as path from "path";

/**
 * Checked-in control for G14's history range scan.
 *
 * WHY THIS EXISTS. `scripts/check-identity.sh --push-range` is the branch of the
 * identity gate that actually matters: the env checks confirm what the NEXT
 * commit will carry, while the range scan is the only thing that inspects the
 * commits a push is about to publish. It had been red-tested by hand twice
 * during review, in two different sessions, and neither run left any evidence in
 * the repository — so by the project's own standard ("no check's green is
 * evidence until it has been watched going red on a known-bad input") the most
 * important branch of G14 was in exactly the category this whole exercise exists
 * to empty.
 *
 * It is also the branch hardest to exercise incidentally: it only runs during a
 * real `git push`, which no test and no CI job performs.
 *
 * Method: build a throwaway repository in a temp directory with a deliberately
 * bad commit, feed the scan a ref line on stdin exactly as git's pre-push hook
 * does, and assert it fails. Nothing touches this repository or any remote.
 */

const REPO = execFileSync("git", ["rev-parse", "--show-toplevel"], { encoding: "utf-8" }).trim();
const SCRIPT = path.join(REPO, "scripts/check-identity.sh");
const CONF = path.join(REPO, ".githooks/identity.conf");

/** Run the scan inside `cwd`, feeding `refLine` on stdin like git does. */
function runScan(cwd: string, refLine: string, remoteUrl: string) {
  try {
    const stdout = execFileSync(
      "bash",
      [SCRIPT, "--push-range", "origin", remoteUrl],
      {
        cwd,
        input: refLine,
        encoding: "utf-8",
        stdio: ["pipe", "pipe", "pipe"],
        // CI MUST be unset. check-identity.sh short-circuits with `exit 0` when
        // CI is set — a runner has no identity to attribute — so with CI
        // present this control would pass a known-bad commit and the test would
        // fail on every runner. Verified: same bad commit exits 1 without CI and
        // 0 with CI=true.
        //
        // This test exercises the SCRIPT'S SCANNING LOGIC, not the ambient
        // environment, so the environment must not be allowed to answer for it.
        // Note what the short-circuit also means: the range scan does not run in
        // CI at all. Server-side author verification is tracked as T033.
        env: Object.fromEntries(
          Object.entries(process.env).filter(([k]) => k !== "CI" && k !== "GITHUB_ACTIONS")
        ) as NodeJS.ProcessEnv,
      }
    );
    return { code: 0, out: stdout };
  } catch (e: unknown) {
    const err = e as { status?: number; stdout?: string; stderr?: string };
    return { code: err.status ?? -1, out: (err.stdout ?? "") + (err.stderr ?? "") };
  }
}

/**
 * A scratch repo containing one commit with the given author identity.
 * `when` is an ISO date; the gate grandfathers identities before GATE_EPOCH, so
 * the date is load-bearing, not decoration.
 */
function scratchRepo(authorName: string, authorEmail: string, when: string): { dir: string; sha: string } {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "identity-control-"));
  const git = (...args: string[]) =>
    execFileSync("git", args, {
      cwd: dir,
      encoding: "utf-8",
      env: {
        ...process.env,
        GIT_AUTHOR_NAME: authorName,
        GIT_AUTHOR_EMAIL: authorEmail,
        GIT_AUTHOR_DATE: when,
        GIT_COMMITTER_NAME: authorName,
        GIT_COMMITTER_EMAIL: authorEmail,
        GIT_COMMITTER_DATE: when,
      },
    });
  git("init", "-q", "-b", "main");
  git("config", "user.name", authorName);
  git("config", "user.email", authorEmail);
  // The gate reads identity.conf relative to the repo it is scanning.
  fs.mkdirSync(path.join(dir, ".githooks"), { recursive: true });
  fs.copyFileSync(CONF, path.join(dir, ".githooks/identity.conf"));
  fs.writeFileSync(path.join(dir, "f.txt"), "x\n");
  git("add", "-A");
  git("commit", "-q", "-m", "control commit", "--no-verify");
  const sha = git("rev-parse", "HEAD").trim();
  return { dir, sha };
}

const ZERO = "0000000000000000000000000000000000000000";
const GOOD_REMOTE = "https://github.com/nkratk/llm-trust-guard.git";

describe("G14 range scan: control (the branch that only runs during a real push)", () => {
  it("REJECTS a post-epoch commit authored by an assistant identity", () => {
    // The known-bad input. If this ever passes, the forbidden-substring scan has
    // stopped working and commits attributing authorship to a tool can be pushed.
    const { dir, sha } = scratchRepo("Claude", "noreply@anthropic.com", "2026-12-20T10:00:00 +0000");
    try {
      const { code, out } = runScan(dir, `refs/heads/main ${sha} refs/heads/main ${ZERO}\n`, GOOD_REMOTE);
      expect(code, `scan should have failed. Output:\n${out}`).not.toBe(0);
      // Assert the FORBIDDEN-SUBSTRING branch specifically, not merely that
      // something failed. Two mechanisms fire on this input — the exact-identity
      // mismatch and the substring scan — so a looser assertion would pass even
      // if the substring scan were deleted, which is passing for the wrong
      // reason. Verified output contains:
      //   ✗   └ forbidden substring "claude"
      //   ✗   └ forbidden substring "anthropic"
      //   ✗   └ forbidden substring "noreply@anthropic"
      expect(out, `the forbidden-substring scan did not fire. Output:\n${out}`)
        .toMatch(/forbidden substring "claude"/);
      expect(out).toMatch(/forbidden substring "anthropic"/);
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it("ACCEPTS the maintainer identity on an otherwise identical commit", () => {
    // The discriminating half. Without it, a scan that rejects EVERYTHING would
    // pass the test above — an experiment whose arms behave identically has no
    // discriminating power, which is this project's own corollary.
    const { dir, sha } = scratchRepo("Nandakishore Leburu", "nkleburu@gmail.com", "2026-12-20T10:00:00 +0000");
    try {
      const { code, out } = runScan(dir, `refs/heads/main ${sha} refs/heads/main ${ZERO}\n`, GOOD_REMOTE);
      expect(code, `scan should have passed for the maintainer identity. Output:\n${out}`).toBe(0);
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it("REJECTS a push aimed at a remote outside the expected account", () => {
    // `git remote get-url origin` is not the push destination: `git push backup
    // main` never touches origin. This asserts the destination check uses the
    // URL git actually hands the hook.
    const { dir, sha } = scratchRepo("Nandakishore Leburu", "nkleburu@gmail.com", "2026-12-20T10:00:00 +0000");
    try {
      const { code, out } = runScan(
        dir,
        `refs/heads/main ${sha} refs/heads/main ${ZERO}\n`,
        "https://github.com/someone-else/llm-trust-guard.git"
      );
      expect(code, `scan should have rejected a foreign remote. Output:\n${out}`).not.toBe(0);
      expect(out).toMatch(/push destination/i);
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });
});
