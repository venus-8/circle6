// Background run/stop of the built binary for `make start|stop` (#18).
// Env (exported by the Makefile): BIN, CONFIG, ARGS (whitespace-split), PID, LOG.
// Unprivileged only: no sudo anywhere.
// bun missing: brew install oven-sh/bun/bun
import { closeSync, existsSync, openSync, readFileSync, rmSync, writeFileSync } from "node:fs";

const env = (k: string): string => process.env[k] ?? "";
const BIN = env("BIN");
const CONFIG = env("CONFIG");
const ARGS = env("ARGS").split(/\s+/).filter(Boolean);
const PID = env("PID");
const LOG = env("LOG");

function fail(msg: string): never {
  console.error(msg);
  process.exit(1);
}

if (!BIN || !PID || !LOG) fail("run.ts: BIN, PID and LOG must be set (use make)");

function readPid(): number | null {
  if (!existsSync(PID)) return null;
  const n = Number.parseInt(readFileSync(PID, "utf8").trim(), 10);
  return Number.isInteger(n) && n > 0 ? n : null;
}

// EPERM means the process exists but belongs to another user (an old root run).
function alive(pid: number): boolean {
  try {
    process.kill(pid, 0);
    return true;
  } catch (e) {
    return (e as NodeJS.ErrnoException).code === "EPERM";
  }
}

const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

async function start(): Promise<void> {
  const old = readPid();
  if (old !== null && alive(old)) fail(`already running (pid ${old})`);
  rmSync(PID, { force: true });

  // A log left by a root run is root-owned; build/ is ours, so removing it works.
  rmSync(LOG, { force: true });

  const fd = openSync(LOG, "w");
  const proc = Bun.spawn([BIN, "--config", CONFIG, ...ARGS], {
    stdin: "ignore",
    stdout: fd,
    stderr: fd,
    detached: true,
  });
  closeSync(fd);
  proc.unref();
  const pid = proc.pid;
  writeFileSync(PID, `${pid}\n`);

  await sleep(1000);
  if (!alive(pid)) {
    console.error("failed to start; log:");
    console.error(readFileSync(LOG, "utf8"));
    rmSync(PID, { force: true });
    process.exit(1);
  }
  console.log(`started pid ${pid}, log ${LOG}`);
}

async function stop(): Promise<void> {
  const pid = readPid();
  if (pid === null || !alive(pid)) {
    rmSync(PID, { force: true });
    return;
  }
  try {
    process.kill(pid, "SIGTERM");
  } catch (e) {
    if ((e as NodeJS.ErrnoException).code === "EPERM") {
      fail(`pid ${pid} belongs to another user (an old sudo run); not stopping it, pidfile left`);
    }
    throw e;
  }
  for (let i = 0; i < 14 && alive(pid); i++) await sleep(500);
  if (alive(pid)) fail(`still running (pid ${pid})`);
  rmSync(PID, { force: true });
}

const sub = process.argv[2];
if (sub === "start") await start();
else if (sub === "stop") await stop();
else fail("usage: bun scripts/run.ts start|stop");
