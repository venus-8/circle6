// Installs the built Circle6.app into /Applications and opens it (`make local`, #87). Owner only.
// Usage: bun scripts/install.ts <built Circle6.app>
// Local install (remove-app + cp -R + open) with two deviations: the running app
// is quit gracefully by bundle id and waited for, never pkill'ed; a stuck app fails the install. The
// new bundle's signature is verified first, so a build macOS will refuse never replaces the install.
import { existsSync } from "node:fs";

const BUNDLE_ID = "app.circle6";
const DEST = "/Applications/Circle6.app";
const LSREGISTER =
  "/System/Library/Frameworks/CoreServices.framework/Frameworks/LaunchServices.framework/Support/lsregister";
const QUIT_TIMEOUT_MS = 15_000;

function run(cmd: string[]): { ok: boolean; out: string; err: string } {
  const p = Bun.spawnSync(cmd, { stdout: "pipe", stderr: "pipe" });
  return { ok: p.exitCode === 0, out: p.stdout.toString().trim(), err: p.stderr.toString().trim() };
}

function fail(msg: string): never {
  console.error(`install: ${msg}`);
  process.exit(1);
}

// Runs cmd; on failure the message carries the command's own stderr (#192: `open` failed with no reason).
function must(cmd: string[], msg: string): void {
  const r = run(cmd);
  if (!r.ok) fail(r.err ? `${msg}: ${r.err}` : msg);
}

// `application id ... is running` never launches the app (unlike `tell application id ... to quit`).
function isRunning(): boolean {
  return run(["osascript", "-e", `application id "${BUNDLE_ID}" is running`]).out === "true";
}

async function quit(): Promise<void> {
  if (!isRunning()) return;
  console.log(`install: quitting running ${BUNDLE_ID}`);
  run(["osascript", "-e", `tell application id "${BUNDLE_ID}" to quit`]);
  const deadline = Date.now() + QUIT_TIMEOUT_MS;
  while (isRunning()) {
    if (Date.now() > deadline) fail(`${BUNDLE_ID} did not quit within ${QUIT_TIMEOUT_MS / 1000}s; quit it by hand and rerun`);
    await Bun.sleep(250);
  }
}

const src = process.argv[2];
if (!src || !existsSync(`${src}/Contents/Info.plist`)) fail(`usage: bun scripts/install.ts <built Circle6.app> (got: ${src ?? "nothing"})`);

// Before anything is quit or removed (#192): a build signed with a revoked certificate replaced the
// install, AMFI refused it (-420) and Gatekeeper offered to trash it as malware.
must(
  ["codesign", "--verify", "--deep", "--strict", src],
  `signature of ${src} is invalid, ${DEST} left as is`,
);
await quit();
if (existsSync(DEST)) {
  if (existsSync(LSREGISTER)) run([LSREGISTER, "-u", DEST]);
  must(["rm", "-rf", DEST], `cannot remove ${DEST}`);
}
must(["ditto", src, DEST], `cannot copy ${src} to ${DEST}`);
must(["open", DEST], `cannot open ${DEST}`);

const plist = `${DEST}/Contents/Info.plist`;
const key = (k: string) => run(["/usr/libexec/PlistBuddy", "-c", `Print :${k}`, plist]).out;
console.log(`local: installed Circle6 ${key("CFBundleShortVersionString")} build ${key("CFBundleVersion")} rev ${key("GitRevision")} (Release)`);
