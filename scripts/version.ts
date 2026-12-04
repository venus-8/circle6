// Build version for the Makefile's GIT_VERSION (#82): MAJOR.MINOR.(PATCH+N)[-g<sha7>][-dirty].
// N = commits since the nearest bare-semver tag. Tags with a `v` prefix never match (--match '[0-9]*');
// a matching tag that is not strict X.Y.Z (pre-release suffix) is not rewritten: the raw describe string is printed.
// bun missing: brew install oven-sh/bun/bun

const DESCRIBE = /^(\d+)\.(\d+)\.(\d+)-(\d+)-g([0-9a-f]+)(-dirty)?$/;

export function formatVersion(describe: string): string {
  const m = DESCRIBE.exec(describe.trim());
  if (!m) return describe.trim();
  const [, major, minor, patch, n, sha, dirty] = m;
  const count = Number.parseInt(n, 10);
  const base = `${major}.${minor}.${Number.parseInt(patch, 10) + count}`;
  return `${base}${count > 0 ? `-g${sha}` : ""}${dirty ?? ""}`;
}

export function formatUntagged(count: number, sha: string, dirty: boolean): string {
  return `0.0.${count}-g${sha}${dirty ? "-dirty" : ""}`;
}

function git(args: string[]): { ok: boolean; out: string } {
  const p = Bun.spawnSync(["git", ...args], { stdout: "pipe", stderr: "pipe" });
  return { ok: p.exitCode === 0, out: p.stdout.toString().trim() };
}

function main(): string {
  if (!git(["rev-parse", "--git-dir"]).ok) return "dev";
  const d = git(["describe", "--tags", "--long", "--dirty", "--match", "[0-9]*"]);
  if (d.ok) return formatVersion(d.out);
  const count = git(["rev-list", "--count", "HEAD"]);
  const sha = git(["rev-parse", "--short=7", "HEAD"]);
  if (!count.ok || !sha.ok) return "dev";
  const dirty = git(["status", "--porcelain"]).out !== "";
  return formatUntagged(Number.parseInt(count.out, 10), sha.out, dirty);
}

if (import.meta.main) console.log(main());
