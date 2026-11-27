/**
 * The append-only JSONL audit writer, and the checkpoint publisher.
 *
 * This is the file side of ADR-004: it owns the hash chain (the running head and
 * the sequence), builds each record chained to the last, appends it, and
 * periodically publishes the head as a checkpoint so a wholesale file swap is
 * caught. The checkpoint never goes to stdout — in wrap mode that is the agent's
 * JSON-RPC stream — so it goes to stderr or syslog.
 *
 * The chain outlives the process (ADR-004, 2026-11-22 amendment): a writer opened
 * on a log that already has records continues from the last one, which
 * {@link readChainTail} finds and checks. Starting from genesis again would make
 * `audit verify` read an honest second session as tampering.
 *
 * And a log has one writer at a time (ADR-004, 2026-11-22 amendment, "single-writer
 * lock"): two processes appending to one file at once would each continue from the
 * same head and fork the chain. {@link openAudit} takes `<path>.lock` before it reads
 * the tail, so the tail it reads cannot go stale under it.
 */
import { createHash, randomBytes } from 'node:crypto';
import {
  appendFileSync,
  closeSync,
  fstatSync,
  linkSync,
  mkdirSync,
  openSync,
  readFileSync,
  readSync,
  unlinkSync,
  writeSync,
} from 'node:fs';
import { hostname as osHostname } from 'node:os';
import { basename, dirname, isAbsolute, join } from 'node:path';
import { kill, pid as processId } from 'node:process';
import {
  type AuditFields,
  type AuditRecord,
  buildRecord,
  GENESIS_HASH,
  recordHashHolds,
  type SecurityEvent,
  serializeRecord,
  type TelemetrySink,
} from '@tunedness/mcpguard-core';
import { CliError, EXIT, messageOf } from './errors.js';
import type { AuditRecorder } from './runtime.js';

/** Where a checkpoint is published. */
export interface CheckpointSink {
  write(chunk: string): unknown;
}

/** How the writer is configured. */
export interface AuditWriterOptions {
  readonly path: string;
  readonly auditKey: string | undefined;
  readonly checkpointEvery: number;
  readonly checkpoint: CheckpointSink | undefined;
  /** Injected so tests can avoid the real filesystem. */
  readonly append?: (path: string, line: string) => void;
  /** The chain head to continue from, when re-opening an existing log. */
  readonly resumeFrom?: { seq: number; head: string } | undefined;
}

/** Where a chain stands: the last record's sequence number and hash. */
export interface ChainTail {
  readonly seq: number;
  readonly head: string;
}

/**
 * The longest last line {@link readChainTail} will look at. A record is a few
 * kilobytes (the masked content is capped at 4 KiB); a "line" this long is not
 * one, and reading it all to find out would make a corrupt file slow to refuse.
 */
const MAX_TAIL_LINE_BYTES = 4 * 1024 * 1024;
const TAIL_CHUNK_BYTES = 64 * 1024;
const NEWLINE = 0x0a;

/**
 * Reads the last record of an existing audit log, so a new writer can continue
 * its chain.
 *
 * Returns `undefined` when there is nothing to continue from — no file, or an
 * empty one — and the writer starts at genesis. Anything else must be a complete
 * last line that parses as a record whose own hash recomputes; otherwise this
 * throws and the process does not start. Falling back to genesis would bury a
 * tampered or truncated chain under new records, which erases the evidence.
 *
 * It reads from the end of the file in chunks, so the cost is the size of the
 * last line, not of the log.
 */
export function readChainTail(path: string): ChainTail | undefined {
  let fd: number;
  try {
    fd = openSync(path, 'r');
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code === 'ENOENT') return undefined;
    throw unreadableLog(path, error);
  }
  try {
    const size = fstatSync(fd).size;
    if (size === 0) return undefined;

    const last = Buffer.alloc(1);
    readSync(fd, last, 0, 1, size - 1);
    if (last[0] !== NEWLINE) throw unusableLog(path, 'the last line is not complete');

    // The last line is what lies between the newline before it and the final one.
    const end = size - 1;
    const parts: Buffer[] = [];
    let readFrom = end;
    let lineStart = 0;
    while (readFrom > 0) {
      if (end - readFrom > MAX_TAIL_LINE_BYTES)
        throw unusableLog(path, 'the last line is too long');
      const length = Math.min(TAIL_CHUNK_BYTES, readFrom);
      const chunk = Buffer.alloc(length);
      readSync(fd, chunk, 0, length, readFrom - length);
      const newline = chunk.lastIndexOf(NEWLINE);
      if (newline >= 0) {
        parts.unshift(chunk.subarray(newline + 1));
        lineStart = readFrom - length + newline + 1;
        break;
      }
      parts.unshift(chunk);
      readFrom -= length;
    }
    if (end - lineStart > MAX_TAIL_LINE_BYTES) throw unusableLog(path, 'the last line is too long');
    if (end === lineStart) throw unusableLog(path, 'the last line is empty');

    let record: unknown;
    try {
      record = JSON.parse(Buffer.concat(parts).toString('utf8'));
    } catch {
      throw unusableLog(path, 'the last line is not valid JSON');
    }
    if (
      typeof record !== 'object' ||
      record === null ||
      Array.isArray(record) ||
      !Number.isSafeInteger((record as AuditRecord).seq) ||
      (record as AuditRecord).seq < 0 ||
      !/^[0-9a-f]{64}$/.test(String((record as AuditRecord).hash))
    ) {
      throw unusableLog(path, 'the last line is not an audit record');
    }
    if (!recordHashHolds(record as AuditRecord)) {
      throw unusableLog(path, 'the last record does not match its own hash');
    }
    return { seq: (record as AuditRecord).seq, head: (record as AuditRecord).hash };
  } catch (error) {
    // `open` can succeed on a path that cannot be read (a directory: EISDIR on the
    // first read; a failing disk: EIO), so every read failure is the operator's to fix.
    if (error instanceof CliError) throw error;
    throw unreadableLog(path, error);
  } finally {
    closeSync(fd);
  }
}

function unreadableLog(path: string, cause: unknown): CliError {
  return new CliError(`cannot read the audit log ${path}: ${messageOf(cause)}`, {
    exitCode: EXIT.runtime,
    hints: [
      'fix the file permissions, or point `audit.path` at a file this user can read and write',
    ],
    cause,
  });
}

function unusableLog(path: string, reason: string): CliError {
  return new CliError(`the audit log ${path} cannot be continued: ${reason}`, {
    exitCode: EXIT.integrity,
    hints: [
      `inspect it with \`mcpguard audit verify ${path}\``,
      'then move or archive the file; the next start opens a new log and a new chain',
      'the file was left as it was',
    ],
  });
}

/** The directory the default audit logs live in, relative to the policy file. */
export const DEFAULT_AUDIT_DIR = '.mcpguard';
/** The default log of `serve`, which fronts every server through one process. */
export const SERVE_AUDIT_FILE = 'audit.jsonl';

const LONGEST_SERVER_NAME_IN_FILE = 64;

/**
 * The file name `wrap` gives the server `name` when the policy sets no `audit.path`.
 *
 * The name is the operator's and may hold anything, a path separator included, so
 * every character outside a plain file-name set becomes `_`, and a name past 64
 * characters is cut. A name that comes out different from what was typed ends with the
 * first 8 hex characters of its SHA-256, so `a/b`, `a b` and `a_b` are three logs and not
 * one (ADR-004, 2026-11-24 amendment); a name that needed no change keeps its plain file
 * name, which is the one earlier versions wrote. `audit verify --server` uses this too.
 */
export function wrapAuditFileName(serverName: string): string {
  const safe = serverName.replace(/[^A-Za-z0-9._-]/g, '_').slice(0, LONGEST_SERVER_NAME_IN_FILE);
  const base = safe === '' ? 'server' : safe;
  if (base === serverName) return `audit-${base}.jsonl`;
  const hash = createHash('sha256').update(serverName).digest('hex').slice(0, HASH_HEX_CHARS);
  return `audit-${base}-${hash}.jsonl`;
}

/** Launchers whose own name says nothing about the server: the script they run does. */
const LAUNCHERS = new Set([
  'node',
  'nodejs',
  'deno',
  'bun',
  'bunx',
  'npx',
  'tsx',
  'python',
  'python3',
  'py',
  'uv',
  'uvx',
  'pipx',
  'ruby',
  'php',
  'java',
]);
/** Run a script file or an inline command string, and then a command of its own. */
const SHELLS = new Set(['sh', 'bash', 'zsh', 'dash']);
const SCRIPT_FILE = /\.(?:[cm]?[jt]s|py|rb|php|jar|sh)$/i;
/**
 * Flags that take no value, so the word after one is still the launcher's own operand. Any
 * other flag may be followed by its value (`--token abc`), which is never a name.
 */
const VALUELESS_FLAGS = new Set([
  '-y',
  '--yes',
  '-q',
  '--quiet',
  '-s',
  '--silent',
  '--no-install',
  '-i',
  '--ignore-environment',
]);
/** A path or package spec and nothing else: no `NAME=value`, no spaces, no inline code. */
const NAME_CANDIDATE = /^[A-Za-z0-9._@/+~-]+$/;
const ENV_ASSIGNMENT = /^[A-Za-z_][A-Za-z0-9_]*=/;
const MAX_ENV_NESTING = 4;
const HASH_HEX_CHARS = 8;
const LONGEST_COMMAND_BASE = 32;

/** What a `wrap` without `--name` runs: the command and its arguments, as given. */
export interface WrappedCommand {
  readonly command: string;
  readonly args: readonly string[];
}

/** `/a/b/server.mjs` -> `server`; a scoped package `@x/server-y` -> `server-y`. */
function stemOf(token: string): string {
  const base = basename(token);
  const dot = base.lastIndexOf('.');
  return dot > 0 ? base.slice(0, dot) : base;
}

/**
 * The file name a `wrap` without `--name` gives its default log (ADR-004, 2026-11-23
 * amendment): the base name of the command, or of its first script argument when the
 * command is only a launcher (`node server.mjs`), then the first 8 hex characters of the
 * SHA-256 of the whole argv. Two different upstreams never share a file; the same command
 * started twice does, and the lock refuses the second. Only the file name is derived: the
 * server's name, in the rules and in the records, stays `server`.
 */
export function derivedWrapAuditFileName(wrapped: WrappedCommand): string {
  const base = commandBaseName(wrapped.command, wrapped.args, 0);
  const safe = base.replace(/[^A-Za-z0-9._-]/g, '_').slice(0, LONGEST_COMMAND_BASE);
  const hash = createHash('sha256')
    .update(JSON.stringify([wrapped.command, ...wrapped.args]))
    .digest('hex')
    .slice(0, HASH_HEX_CHARS);
  return `audit-${safe === '' ? 'server' : safe}-${hash}.jsonl`;
}

/**
 * The name part of a default log. It ends up in a file name and in the stderr log, so only
 * words that are certainly a program or a script can be taken from the arguments: never a
 * `KEY=secret` assignment, a flag's value or an inline command string. Anything else falls
 * back to the command's own name; the hash tells the upstreams apart.
 */
function commandBaseName(command: string, args: readonly string[], depth: number): string {
  const own = stemOf(command);
  const name = own.toLowerCase();
  if (name === 'env') return envBaseName(own, args, depth);
  if (SHELLS.has(name)) {
    // `sh server.sh` runs a file; `sh -c 'KEY=secret server'` runs a string.
    const first = args[0];
    return first !== undefined && SCRIPT_FILE.test(first) && NAME_CANDIDATE.test(first)
      ? stemOf(first)
      : own;
  }
  if (!LAUNCHERS.has(name)) return own;
  // `node --import hook.mjs server.mjs`: a flag's value is not the script, so a file that
  // looks like one wins over the first bare argument (`npx -y @scope/server`).
  const script = args.find((arg) => SCRIPT_FILE.test(arg) && NAME_CANDIDATE.test(arg));
  if (script !== undefined) return stemOf(script);
  for (const arg of args) {
    if (arg === '') continue;
    if (arg.startsWith('-')) {
      if (VALUELESS_FLAGS.has(arg) || arg.includes('=')) continue;
      break; // this flag may own the next word
    }
    return NAME_CANDIDATE.test(arg) ? stemOf(arg) : own;
  }
  return own;
}

/** `env KEY=secret server --x` is the program `server`; the assignments are skipped. */
function envBaseName(own: string, args: readonly string[], depth: number): string {
  if (depth >= MAX_ENV_NESTING) return own;
  for (let i = 0; i < args.length; i += 1) {
    const arg = args[i] ?? '';
    if (ENV_ASSIGNMENT.test(arg) || VALUELESS_FLAGS.has(arg)) continue;
    if (arg === '' || arg.startsWith('-') || !NAME_CANDIDATE.test(arg)) return own;
    return commandBaseName(arg, args.slice(i + 1), depth + 1);
  }
  return own;
}

/**
 * Where a process's audit log goes. A path the policy sets is shared by whoever
 * reads that policy, and the lock decides who writes; a path it does not set is
 * this process's own: `wrap` per server name (or, with no `--name`, per upstream command),
 * `serve` one for the gateway.
 * Relative paths resolve against the policy file's directory, not the cwd.
 */
export function resolveAuditPath(
  dir: string,
  configured: string | undefined,
  writer:
    | { readonly via: 'serve' }
    | { readonly via: 'wrap'; readonly serverName: string }
    | { readonly via: 'wrap'; readonly unnamed: WrappedCommand },
): string {
  const file =
    writer.via === 'serve'
      ? SERVE_AUDIT_FILE
      : 'unnamed' in writer
        ? derivedWrapAuditFileName(writer.unnamed)
        : wrapAuditFileName(writer.serverName);
  const path = configured ?? join(DEFAULT_AUDIT_DIR, file);
  return isAbsolute(path) ? path : join(dir, path);
}

/**
 * How a log's path came about, which decides what the way out of a refused lock is:
 * a path the policy sets is shared on purpose, a default `wrap` path is the server
 * name's, a default `serve` path is the directory's.
 */
export type AuditPathOrigin = 'policy' | 'wrap-default' | 'serve-default';

/** Who holds an audit log's lock, as written into the lock file. */
export interface LockHolder {
  readonly pid: number;
  /** ISO 8601. */
  readonly startedAt: string;
  /** Where the pid lives: a pid says nothing about a process on another host or namespace. */
  readonly host: string;
}

/** A held single-writer lock on an audit log. */
export interface AuditLock {
  readonly path: string;
  /** The dead process's lock this one took over, when it did. */
  readonly tookOverFrom: LockHolder | undefined;
  /** Removes the lock if it is still this process's. Safe to call twice. */
  release(): void;
}

/** What {@link acquireAuditLock} reads from the outside; tests replace it. */
export interface LockEnvironment {
  readonly pid?: number;
  readonly hostname?: string;
  readonly now?: () => Date;
  /** Whether a process with this pid is running. */
  readonly isAlive?: (pid: number) => boolean;
}

/** `kill(pid, 0)` delivers nothing: it only says whether the process exists. */
function pidIsAlive(target: number): boolean {
  try {
    kill(target, 0);
    return true;
  } catch (error) {
    // EPERM: it exists and belongs to somebody else. Only ESRCH says it is gone.
    return (error as NodeJS.ErrnoException).code !== 'ESRCH';
  }
}

function readHolder(lockPath: string): LockHolder | undefined {
  let parsed: unknown;
  try {
    parsed = JSON.parse(readFileSync(lockPath, 'utf8'));
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code === 'ENOENT') throw error;
    return undefined;
  }
  const holder = parsed as Partial<LockHolder> | null;
  if (
    typeof holder !== 'object' ||
    holder === null ||
    !Number.isSafeInteger(holder.pid) ||
    (holder.pid as number) <= 0 ||
    typeof holder.startedAt !== 'string' ||
    typeof holder.host !== 'string' ||
    holder.host === ''
  ) {
    return undefined;
  }
  return { pid: holder.pid as number, startedAt: holder.startedAt, host: holder.host };
}

/** The locks this process holds, so a lock naming this process is never mistaken for a stale one. */
const heldHere = new Set<string>();

/**
 * Takes the single-writer lock `<path>.lock`, created exclusively (see
 * {@link createLockFile}); the file holds the holder's pid, host and start time.
 *
 * On the same host, a lock whose pid is running refuses the start (`EXIT.runtime`: the
 * chain is not broken, there is just another writer), and one whose pid is gone is a
 * crashed process's and is taken over; the result says so, for the caller to report. A
 * lock that names this very pid, and is not one this process holds, is also stale: its
 * writer is an earlier process that had the same pid (a restarted container). A lock of
 * another host is refused whatever its pid: a pid says nothing about a process there, and
 * `kill(pid, 0)` cannot reach it. A lock file that is not ours to read is refused too.
 *
 * @throws {CliError} when another process may hold the lock, or the lock cannot be made.
 */
export function acquireAuditLock(
  path: string,
  environment: LockEnvironment = {},
  origin: AuditPathOrigin = 'policy',
): AuditLock {
  const pid = environment.pid ?? processId;
  const host = environment.hostname ?? osHostname();
  const now = environment.now ?? (() => new Date());
  const isAlive = environment.isAlive ?? pidIsAlive;
  const lockPath = `${path}.lock`;
  const self: LockHolder = { pid, startedAt: now().toISOString(), host };

  try {
    mkdirSync(dirname(lockPath), { recursive: true });
  } catch (error) {
    throw cannotLock(lockPath, error);
  }

  let tookOverFrom: LockHolder | undefined;
  for (let attempt = 0; attempt < 5; attempt++) {
    if (!createLockFile(lockPath, self)) {
      const holder = readHolderOrRetry(lockPath);
      if (holder === 'gone') continue;
      if (holder === undefined) throw unreadableLock(path, lockPath);
      if (holder.host !== host) throw foreignLock(path, lockPath, holder, host);
      const mine = holder.pid === pid;
      if (mine ? heldHere.has(lockPath) : isAlive(holder.pid)) {
        throw heldLock(path, lockPath, holder, origin);
      }
      if (takeOver(lockPath, holder, self, isAlive)) tookOverFrom = holder;
      continue;
    }
    heldHere.add(lockPath);
    let released = false;
    return {
      path: lockPath,
      tookOverFrom,
      release: () => {
        if (released) return;
        released = true;
        heldHere.delete(lockPath);
        // Another process may have taken a lock we were wrongly believed to have
        // lost; never delete what is not ours.
        const holder = readHolderQuietly(lockPath);
        if (
          holder?.pid === self.pid &&
          holder.host === self.host &&
          holder.startedAt === self.startedAt
        ) {
          removeQuietly(lockPath);
        }
      },
    };
  }
  throw cannotLock(lockPath, new Error('the lock kept changing hands while it was being taken'));
}

/**
 * Creates the lock file whole and exclusively: the content is written to a file of its
 * own, which is then hard-linked to the lock path (`link` fails with EEXIST when the lock
 * exists, like `O_EXCL`). A lock file is therefore never seen empty, by a second process
 * reading it or after a crash between create and write. Where the filesystem has no hard
 * links, it falls back to `O_EXCL` on the lock path itself.
 *
 * @returns false when the lock already exists.
 */
function createLockFile(lockPath: string, self: LockHolder): boolean {
  const content = `${JSON.stringify(self)}\n`;
  const temp = `${lockPath}.${randomBytes(6).toString('hex')}.tmp`;
  try {
    const fd = openSync(temp, 'wx', 0o600);
    try {
      writeSync(fd, content);
    } finally {
      closeSync(fd);
    }
    linkSync(temp, lockPath);
    return true;
  } catch (error) {
    const code = (error as NodeJS.ErrnoException).code;
    if (code === 'EEXIST') return false;
    if (code === 'EPERM' || code === 'ENOTSUP' || code === 'EXDEV' || code === 'ENOSYS') {
      return createLockFileInPlace(lockPath, content);
    }
    throw cannotLock(lockPath, error);
  } finally {
    removeQuietly(temp);
  }
}

function createLockFileInPlace(lockPath: string, content: string): boolean {
  let fd: number;
  try {
    fd = openSync(lockPath, 'wx', 0o600);
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code === 'EEXIST') return false;
    throw cannotLock(lockPath, error);
  }
  try {
    writeSync(fd, content);
  } catch (error) {
    closeSync(fd);
    removeQuietly(lockPath);
    throw cannotLock(lockPath, error);
  }
  closeSync(fd);
  return true;
}

/** Reads the holder; `'gone'` when the file vanished between the failed create and the read. */
function readHolderOrRetry(lockPath: string): LockHolder | undefined | 'gone' {
  try {
    return readHolder(lockPath);
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code === 'ENOENT') return 'gone';
    throw cannotLock(lockPath, error);
  }
}

function readHolderQuietly(lockPath: string): LockHolder | undefined {
  try {
    return readHolder(lockPath);
  } catch {
    return undefined;
  }
}

const TAKEOVER_WAIT_MS = 50;
const TAKEOVER_WAIT_TRIES = 40;

/** Blocks the thread for `ms`; the lock is taken before anything else runs. */
function pause(ms: number): void {
  Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, ms);
}

/**
 * Removes a dead holder's lock, one process at a time. Takeovers queue on
 * `<lock>.takeover`, which is created exclusively and, like the lock, names its owner (pid,
 * host, start time): whoever has it looks at the lock again and removes it only if it is
 * still the stale lock that was read. A lock a process took after that read is never moved,
 * so a live lock can neither be lost nor overwritten.
 *
 * A queue file whose owner died (a crash in the few instructions it is held) is stale by the
 * lock's own rule: on the same host it is removed, another host's is refused with the way to
 * clear it by hand.
 *
 * Known limit, accepted: clearing a dead queue file is a check followed by a delete, and that
 * pair is not atomic. If a crash inside the queue coincides with two starts in the same
 * instant, both can find the same dead file; one may delete the queue file the other has just
 * created, and both then sit in the queue and both take the lock over. That needs a process
 * to die inside the few instructions the queue is held, and two starts to find its file in
 * the same instant, so it is not closed here. Should it happen, the chain forks, and
 * `mcpguard audit verify` reports the fork as a broken chain: the evidence is not lost, only
 * the exclusivity for that one start.
 *
 * @returns whether the stale lock was removed (false: it had already changed hands).
 */
function takeOver(
  lockPath: string,
  stale: LockHolder,
  self: LockHolder,
  isAlive: (pid: number) => boolean,
): boolean {
  const guardPath = `${lockPath}.takeover`;
  let acquired = false;
  let lastOwner: LockHolder | undefined;
  for (let attempt = 0; attempt < TAKEOVER_WAIT_TRIES && !acquired; attempt++) {
    if (createLockFile(guardPath, self)) {
      acquired = true;
      break;
    }
    const owner = readHolderOrRetry(guardPath);
    if (owner === 'gone') continue;
    if (owner === undefined) throw stuckQueue(guardPath, lockPath, undefined, self.host);
    if (owner.host !== self.host) throw stuckQueue(guardPath, lockPath, owner, self.host);
    // The queue is only held for the moment it takes to look at the lock and remove it, and
    // never across a call from this process into another: a queue that names this pid, or
    // a pid that is gone, was left by a process that ended inside it.
    if (owner.pid === self.pid || !isAlive(owner.pid)) {
      const again = readHolderQuietly(guardPath);
      if (again?.pid === owner.pid && again.startedAt === owner.startedAt) {
        removeQuietly(guardPath);
      }
      continue;
    }
    lastOwner = owner;
    pause(TAKEOVER_WAIT_MS);
  }
  if (!acquired) throw stuckQueue(guardPath, lockPath, lastOwner, self.host);
  try {
    const current = readHolderQuietly(lockPath);
    if (
      current?.pid !== stale.pid ||
      current.host !== stale.host ||
      current.startedAt !== stale.startedAt
    ) {
      return false;
    }
    removeQuietly(lockPath);
    return true;
  } finally {
    const owner = readHolderQuietly(guardPath);
    if (owner?.pid === self.pid && owner.startedAt === self.startedAt) removeQuietly(guardPath);
  }
}

function stuckQueue(
  guardPath: string,
  lockPath: string,
  owner: LockHolder | undefined,
  host: string,
): CliError {
  const who =
    owner === undefined
      ? 'another process'
      : `process ${owner.pid} on host ${owner.host} (since ${owner.startedAt})`;
  return new CliError(
    `${who} has been taking over the audit lock for a while${owner !== undefined && owner.host !== host ? `, and this host is ${host}, so whether it still runs cannot be known` : ''}: ${guardPath}`,
    {
      exitCode: EXIT.runtime,
      hints: [
        `if no mcpguard is starting on this log, delete ${guardPath} by hand` +
          (owner === undefined ? ` and, if the log is still refused, ${lockPath}` : ''),
      ],
    },
  );
}

function removeQuietly(path: string): void {
  try {
    unlinkSync(path);
  } catch {
    // Already gone, or not ours to remove: either way there is nothing more to do.
  }
}

function heldLock(
  path: string,
  lockPath: string,
  holder: LockHolder,
  origin: AuditPathOrigin,
): CliError {
  const way: Record<AuditPathOrigin, string> = {
    policy:
      'the policy sets audit.path, so every process that reads it shares this log: give this process its own path, or leave audit.path out so each wrap server and serve get their own log',
    'wrap-default':
      'wrap writes one log per server name, and without --name per upstream command: give this wrap its own `--name <name>` (or run it with a different command)',
    'serve-default':
      'serve writes one log per directory: run one serve per policy directory, or set a different audit.path for this one',
  };
  return new CliError(
    `the audit log ${path} is already being written by process ${holder.pid} (since ${holder.startedAt})`,
    {
      exitCode: EXIT.runtime,
      hints: [
        'an audit log has one writer at a time: two would fork its hash chain',
        way[origin],
        `if process ${holder.pid} is not an mcpguard that is still running, delete ${lockPath}`,
      ],
    },
  );
}

function foreignLock(path: string, lockPath: string, holder: LockHolder, host: string): CliError {
  return new CliError(
    `the audit log ${path} is locked by process ${holder.pid} on host ${holder.host} (since ${holder.startedAt}); this host is ${host}, so whether it still runs cannot be known`,
    {
      exitCode: EXIT.runtime,
      hints: [
        'an audit log has one writer at a time, and a lock is checked on its own host only: do not share one log between hosts or containers; give each its own `audit.path`',
        `if that process is gone, delete ${lockPath} by hand`,
      ],
    },
  );
}

function unreadableLock(path: string, lockPath: string): CliError {
  return new CliError(`the lock of the audit log ${path} cannot be read: ${lockPath}`, {
    exitCode: EXIT.runtime,
    hints: [
      'it should hold the pid of the process writing the log',
      `if no mcpguard is writing ${path}, delete ${lockPath}`,
    ],
  });
}

function cannotLock(lockPath: string, cause: unknown): CliError {
  return new CliError(`cannot lock the audit log: ${lockPath}: ${messageOf(cause)}`, {
    exitCode: EXIT.runtime,
    hints: ['fix the file permissions, or point `audit.path` at a directory this user can write'],
    cause,
  });
}

/**
 * Says that a dead process's lock was taken over, in the two places a start-up fact
 * goes: the diagnostic stream and the telemetry sink. The previous process died
 * without closing its log, so its last records may sit under no published checkpoint,
 * which is worth an operator knowing.
 */
export function reportLockTakeover(
  holder: LockHolder,
  path: string,
  out: (event: string, detail: Record<string, unknown>) => void,
  telemetry: TelemetrySink,
  clock: () => number,
  sessionId: string,
  serverName: string,
): void {
  out('audit_lock_taken_over', {
    path,
    previousPid: holder.pid,
    previousHost: holder.host,
    previousStartedAt: holder.startedAt,
    hint: 'that process ended without releasing the audit log; its last records may have no published checkpoint',
  });
  const event: SecurityEvent = {
    type: 'security_event',
    kind: 'audit_checkpoint',
    at: clock(),
    sessionId,
    serverName,
    toolName: undefined,
    score: undefined,
    action: 'lock_taken_over',
    evidence: ['audit.lock'],
  };
  telemetry.emit(event);
}

/** An opened audit log: the writer, and the lock that makes it the only one. */
export interface OpenedAudit {
  readonly writer: AuditWriter;
  readonly lock: AuditLock;
}

/**
 * Opens an audit log for writing: takes the lock, then reads the chain tail and
 * builds the writer, in that order. Reading the tail first would let a second
 * process append in the gap and leave this one writing from a head that is no
 * longer the end of the file.
 *
 * Nothing is left locked when this throws.
 */
export function openAudit(
  options: Omit<AuditWriterOptions, 'resumeFrom'>,
  environment?: LockEnvironment,
  origin?: AuditPathOrigin,
): OpenedAudit {
  const lock = acquireAuditLock(options.path, environment, origin);
  try {
    return {
      writer: new AuditWriter({ ...options, resumeFrom: readChainTail(options.path) }),
      lock,
    };
  } catch (error) {
    lock.release();
    throw error;
  }
}

/** A JSONL audit writer that chains and checkpoints. */
export class AuditWriter implements AuditRecorder {
  readonly #options: AuditWriterOptions;
  readonly #append: (path: string, line: string) => void;
  #seq: number;
  #head: string;
  /** The record count the last published checkpoint covered (or this writer started at). */
  #published: number;

  constructor(options: AuditWriterOptions) {
    this.#options = options;
    this.#append =
      options.append ??
      ((path, line) => {
        // Create the log's directory on first write rather than requiring the
        // operator to have made `.mcpguard/` themselves — a proxy that refused
        // to start over a missing directory would be a proxy nobody keeps.
        mkdirSync(dirname(path), { recursive: true });
        appendFileSync(path, line);
      });
    this.#seq = options.resumeFrom === undefined ? 0 : options.resumeFrom.seq + 1;
    this.#head = options.resumeFrom?.head ?? GENESIS_HASH;
    this.#published = this.#seq;
  }

  record(fields: AuditFields, rawContent: string): void {
    const rec = buildRecord(this.#seq, this.#head, fields, rawContent, this.#options.auditKey);
    this.#append(this.#options.path, serializeRecord(rec));
    this.#head = rec.hash;
    this.#seq++;
    if (this.#options.checkpoint !== undefined && this.#seq % this.#options.checkpointEvery === 0) {
      this.#publishCheckpoint();
    }
  }

  /**
   * Publishes the chain head once more as the process ends (ADR-004). A checkpoint
   * goes out every `checkpoint_every` records, so a process that ends between two of
   * them, or before the first, leaves its last records under no published head, and
   * a log cut back to before them would still verify. Nothing is published when this
   * process wrote nothing, or when its last record already carried a checkpoint, and
   * calling it twice publishes once.
   */
  finalCheckpoint(): void {
    if (this.#options.checkpoint === undefined) return;
    if (this.#seq === this.#published) return;
    this.#publishCheckpoint();
  }

  #publishCheckpoint(): void {
    this.#published = this.#seq;
    // The one line, whoever publishes it, so a receiver reads every checkpoint alike.
    this.#options.checkpoint?.write(
      `[mcpguard] ${JSON.stringify({ event: 'audit_checkpoint', seq: this.#seq - 1, head: this.#head })}\n`,
    );
  }

  /** The current chain head, for a final checkpoint at shutdown. */
  get head(): string {
    return this.#head;
  }

  /** The next sequence number, i.e. how many records have been written. */
  get count(): number {
    return this.#seq;
  }
}
