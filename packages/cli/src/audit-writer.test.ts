import { createHash } from 'node:crypto';
import {
  appendFileSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  statSync,
  writeFileSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { type AuditFields, type AuditRecord, verifyChain } from '@tunedness/mcpguard-core';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import {
  AuditWriter,
  acquireAuditLock,
  derivedWrapAuditFileName,
  openAudit,
  readChainTail,
  reportLockTakeover,
  resolveAuditPath,
  wrapAuditFileName,
} from './audit-writer.js';
import { run } from './cli.js';
import { CliError, EXIT } from './errors.js';
import { StringWriter } from './io.js';

/**
 * The chain outlives the process (ADR-004, 2026-11-22 amendment): a writer opened
 * on a log that already has records continues it, and a log that cannot be
 * continued stops the start instead of being written over.
 */

let dir: string;
let path: string;

beforeEach(() => {
  dir = mkdtempSync(join(tmpdir(), 'mcpguard-audit-writer-'));
  path = join(dir, 'nested', 'audit.jsonl');
});
afterEach(() => {
  rmSync(dir, { recursive: true, force: true });
});

function fields(n: number): AuditFields {
  return {
    at: 1_000 + n,
    sessionId: 'sess',
    kind: 'tool_call',
    serverName: 'fx',
    toolName: 'echo',
    action: 'allow',
    score: 0,
    findings: [],
    piiKinds: [],
    maskedContent: `result ${n}`,
    sessionExact: true,
  };
}

/** One process's worth of writing: opens the way `wrap` and `serve` do, writes `n` records. */
function session(n: number, checkpointEvery = 1000): AuditWriter {
  const writer = new AuditWriter({
    path,
    resumeFrom: readChainTail(path),
    auditKey: 'k',
    checkpointEvery,
    checkpoint: undefined,
  });
  for (let i = 0; i < n; i++) writer.record(fields(i), `raw ${i}`);
  return writer;
}

const recordsOf = (): AuditRecord[] =>
  readFileSync(path, 'utf8')
    .split('\n')
    .filter((line) => line !== '')
    .map((line) => JSON.parse(line) as AuditRecord);

function refusal(): CliError {
  try {
    readChainTail(path);
  } catch (error) {
    if (error instanceof CliError) return error;
    throw error;
  }
  throw new Error('expected readChainTail to refuse');
}

describe('a second writer session on the same file', () => {
  it('continues the chain: seq goes on, the first record links to the last, verifyChain holds', () => {
    session(3);
    const second = session(2);
    const records = recordsOf();
    expect(records.map((r) => r.seq)).toEqual([0, 1, 2, 3, 4]);
    expect(records[3]?.prevHash).toBe(records[2]?.hash);
    expect(verifyChain(records)).toMatchObject({ ok: true, head: records[4]?.hash });
    expect(second.count).toBe(5);
    expect(second.head).toBe(records[4]?.hash);
  });

  it('holds over many sessions, and over one that wrote nothing', () => {
    session(1);
    session(0);
    session(1);
    session(2);
    const records = recordsOf();
    expect(records).toHaveLength(4);
    expect(verifyChain(records).ok).toBe(true);
  });

  it('keeps the checkpoint counter on the continued seq', () => {
    session(3, 4);
    const out: string[] = [];
    const writer = new AuditWriter({
      path,
      resumeFrom: readChainTail(path),
      auditKey: 'k',
      checkpointEvery: 4,
      checkpoint: { write: (chunk) => out.push(chunk) },
    });
    writer.record(fields(3), 'raw');
    // The 4th record of the file is seq 3: that is where `checkpointEvery: 4` falls,
    // not 4 records into this process.
    expect(out).toHaveLength(1);
    expect(out[0]).toContain('"seq":3');
    writer.record(fields(4), 'raw');
    expect(out).toHaveLength(1);
  });
});

describe('readChainTail', () => {
  it('returns undefined for a missing file, and writes nothing', () => {
    expect(readChainTail(path)).toBeUndefined();
    expect(() => statSync(path)).toThrow();
  });

  it('returns undefined for an empty file, and the writer starts at genesis', () => {
    path = path.replace('nested/', '');
    expect(readChainTail(path)).toBeUndefined();
    session(2);
    const records = recordsOf();
    expect(records[0]?.seq).toBe(0);
    expect(verifyChain(records).ok).toBe(true);
  });

  it('reports the last record of the file', () => {
    session(3);
    const records = recordsOf();
    expect(readChainTail(path)).toEqual({ seq: 2, head: records[2]?.hash });
  });

  it('finds a last line longer than one read chunk', () => {
    const writer = new AuditWriter({
      path,
      auditKey: 'k',
      checkpointEvery: 1000,
      checkpoint: undefined,
    });
    writer.record(fields(0), 'raw');
    writer.record({ ...fields(1), maskedContent: 'x'.repeat(200_000) }, 'raw');
    const records = recordsOf();
    expect(readChainTail(path)).toEqual({ seq: 1, head: records[1]?.hash });
  });

  it('refuses a last line with no newline (a half-written record) and leaves the file alone', () => {
    session(2);
    const line = readFileSync(path, 'utf8').trimEnd().split('\n')[1] as string;
    writeFileSync(path, `${readFileSync(path, 'utf8').split('\n')[0]}\n${line.slice(0, 40)}`);
    const before = readFileSync(path);
    const error = refusal();
    expect(error.exitCode).toBe(EXIT.integrity);
    expect(error.message).toContain('not complete');
    expect(error.hints.join(' ')).toContain('audit verify');
    expect(readFileSync(path).equals(before)).toBe(true);
  });

  it('refuses a last line that is not JSON, and leaves the file alone', () => {
    session(2);
    appendFileSync(path, 'this is not a record\n');
    const before = readFileSync(path);
    const error = refusal();
    expect(error.exitCode).toBe(EXIT.integrity);
    expect(error.message).toContain('not valid JSON');
    expect(readFileSync(path).equals(before)).toBe(true);
  });

  it('refuses a last line that parses but is not a record', () => {
    session(1);
    for (const junk of ['[]', 'null', '"text"', '{"seq":-1,"hash":"x"}', '{"seq":1}']) {
      appendFileSync(path, `${junk}\n`);
      expect(refusal().message).toContain('not an audit record');
      writeFileSync(path, readFileSync(path, 'utf8').split('\n').slice(0, 1).concat('').join('\n'));
    }
  });

  it('refuses a last record whose hash no longer matches, and leaves the file alone', () => {
    session(3);
    const lines = readFileSync(path, 'utf8').split('\n');
    lines[2] = (lines[2] as string).replace('result 2', 'result X');
    writeFileSync(path, lines.join('\n'));
    const before = readFileSync(path);
    const error = refusal();
    expect(error.exitCode).toBe(EXIT.integrity);
    expect(error.message).toContain('own hash');
    expect(readFileSync(path).equals(before)).toBe(true);
    // And the writer never gets as far as appending.
    expect(() => session(1)).toThrow(CliError);
    expect(readFileSync(path).equals(before)).toBe(true);
  });

  it('refuses a path that is a directory with the runtime exit code, not a raw error', () => {
    mkdirSync(path, { recursive: true });
    const error = refusal();
    expect(error.exitCode).toBe(EXIT.runtime);
    expect(error.message).toContain('cannot read the audit log');
    expect(error.hints.length).toBeGreaterThan(0);
  });

  it('refuses a trailing blank line instead of skipping it', () => {
    session(1);
    appendFileSync(path, '\n');
    expect(refusal().message).toContain('empty');
  });

  it('refuses a last line far longer than a record can be, without reading it all', () => {
    writeFileSync(path.replace('nested/', ''), `${'a'.repeat(5 * 1024 * 1024)}\n`);
    path = path.replace('nested/', '');
    expect(refusal().message).toContain('too long');
  });

  it('is not fooled by a bad record earlier in the file: that is `audit verify`s to find', () => {
    session(3);
    const lines = readFileSync(path, 'utf8').split('\n');
    lines[0] = (lines[0] as string).replace('result 0', 'result X');
    writeFileSync(path, lines.join('\n'));
    expect(readChainTail(path)).toMatchObject({ seq: 2 });
    expect(verifyChain(recordsOf()).ok).toBe(false);
  });
});

describe('finalCheckpoint', () => {
  function writerWith(checkpointEvery: number, out: string[]): AuditWriter {
    return new AuditWriter({
      path,
      resumeFrom: readChainTail(path),
      auditKey: 'k',
      checkpointEvery,
      checkpoint: { write: (chunk) => out.push(chunk) },
    });
  }

  it('publishes the head once when the session ends between two periodic checkpoints', () => {
    const out: string[] = [];
    const writer = writerWith(100, out);
    writer.record(fields(0), 'raw');
    writer.record(fields(1), 'raw');
    expect(out).toHaveLength(0);

    writer.finalCheckpoint();

    const records = recordsOf();
    expect(out).toEqual([
      `[mcpguard] ${JSON.stringify({ event: 'audit_checkpoint', seq: 1, head: records[1]?.hash })}\n`,
    ]);
    writer.finalCheckpoint();
    expect(out).toHaveLength(1);
  });

  it('publishes nothing when this process wrote nothing, even over a log with records', () => {
    session(3);
    const out: string[] = [];
    writerWith(100, out).finalCheckpoint();
    expect(out).toEqual([]);
  });

  it('publishes nothing when the last record already carried a checkpoint', () => {
    const out: string[] = [];
    const writer = writerWith(2, out);
    writer.record(fields(0), 'raw');
    writer.record(fields(1), 'raw');
    expect(out).toHaveLength(1);
    writer.finalCheckpoint();
    expect(out).toHaveLength(1);
  });

  it('counts from the continued seq, so a resumed session publishes the file head', () => {
    session(3);
    const out: string[] = [];
    const writer = writerWith(100, out);
    writer.record(fields(3), 'raw');
    writer.finalCheckpoint();
    const records = recordsOf();
    expect(out).toHaveLength(1);
    expect(out[0]).toContain('"seq":3');
    expect(out[0]).toContain(records[3]?.hash as string);
  });

  it('does nothing without a sink', () => {
    const writer = new AuditWriter({
      path,
      auditKey: 'k',
      checkpointEvery: 100,
      checkpoint: undefined,
    });
    writer.record(fields(0), 'raw');
    expect(() => writer.finalCheckpoint()).not.toThrow();
  });
});

describe('the single-writer lock', () => {
  const lockPath = (): string => `${path}.lock`;
  const holderOf = (): { pid: number; startedAt: string; host: string } =>
    JSON.parse(readFileSync(lockPath(), 'utf8'));
  const HOST = 'host-a';
  /** An environment on one host, so what the tests check is the lock and not the machine. */
  const env = (extra: Parameters<typeof acquireAuditLock>[1] = {}) => ({
    hostname: HOST,
    ...extra,
  });
  const writeLock = (pid: number, startedAt = '2026-11-22T09:00:00.000Z', host = HOST): void => {
    mkdirSync(join(dir, 'nested'), { recursive: true });
    writeFileSync(lockPath(), `${JSON.stringify({ pid, startedAt, host })}\n`);
  };

  it('creates <path>.lock with the pid, host and start time, and release removes it', () => {
    const lock = acquireAuditLock(
      path,
      env({ pid: 4242, now: () => new Date('2026-11-22T10:00:00.000Z') }),
    );
    expect(holderOf()).toEqual({
      pid: 4242,
      startedAt: '2026-11-22T10:00:00.000Z',
      host: HOST,
    });
    expect(lock.tookOverFrom).toBeUndefined();
    lock.release();
    expect(() => statSync(lockPath())).toThrow();
    lock.release();
  });

  it('refuses while the holder is alive: runtime exit, not integrity, with a way out', () => {
    const first = acquireAuditLock(path, env({ pid: 4242 }));
    let error: unknown;
    try {
      acquireAuditLock(path, env({ pid: 5000, isAlive: (pid) => pid === 4242 }));
    } catch (caught) {
      error = caught;
    }
    expect(error).toBeInstanceOf(CliError);
    const refusal = error as CliError;
    expect(refusal.exitCode).toBe(EXIT.runtime);
    expect(refusal.exitCode).not.toBe(EXIT.integrity);
    expect(refusal.message).toContain('already being written by process 4242');
    expect(refusal.hints.join(' ')).toContain('audit.path');
    expect(refusal.hints.join(' ')).toContain(lockPath());
    // The holder's lock is untouched.
    expect(holderOf().pid).toBe(4242);
    first.release();
  });

  it('takes over the lock of a dead pid on the same host and says whose it was', () => {
    writeLock(4242);

    const lock = acquireAuditLock(path, env({ pid: 5000, isAlive: () => false }));

    expect(lock.tookOverFrom).toEqual({
      pid: 4242,
      startedAt: '2026-11-22T09:00:00.000Z',
      host: HOST,
    });
    expect(holderOf().pid).toBe(5000);
    lock.release();
    expect(() => statSync(lockPath())).toThrow();
    // No takeover queue file is left behind.
    expect(readdirSync(join(dir, 'nested'))).toEqual([]);
  });

  it('takes over a lock that names its own pid with another start time: an earlier process had it', () => {
    // A restarted container gets the same small pid again, and a pid always answers for itself.
    writeLock(1);

    const lock = acquireAuditLock(
      path,
      env({ pid: 1, isAlive: () => true, now: () => new Date('2026-11-22T12:00:00.000Z') }),
    );

    expect(lock.tookOverFrom).toEqual({
      pid: 1,
      startedAt: '2026-11-22T09:00:00.000Z',
      host: HOST,
    });
    expect(holderOf().startedAt).toBe('2026-11-22T12:00:00.000Z');
    lock.release();
    expect(() => statSync(lockPath())).toThrow();
  });

  it('does not take a lock this very process holds, even though it names this pid', () => {
    const first = acquireAuditLock(path, env({ pid: 1, isAlive: () => true }));
    expect(() => acquireAuditLock(path, env({ pid: 1, isAlive: () => true }))).toThrow(
      /already being written by process 1/,
    );
    first.release();
  });

  it('refuses the lock of another host, whatever its pid, and tells how to remove it by hand', () => {
    // Two containers on one volume, both pid 1: neither pid says anything about the other host.
    for (const pid of [1, 4242]) {
      writeLock(pid, '2026-11-22T09:00:00.000Z', 'host-b');
      let error: unknown;
      try {
        acquireAuditLock(path, env({ pid: 1, isAlive: () => false }));
      } catch (caught) {
        error = caught;
      }
      expect(error).toBeInstanceOf(CliError);
      const refusal = error as CliError;
      expect(refusal.exitCode).toBe(EXIT.runtime);
      expect(refusal.message).toContain('host-b');
      expect(refusal.message).toContain(HOST);
      expect(refusal.hints.join(' ')).toContain(`delete ${lockPath()} by hand`);
      // Not taken over: the file is exactly as the other host left it.
      expect(holderOf()).toEqual({ pid, startedAt: '2026-11-22T09:00:00.000Z', host: 'host-b' });
    }
  });

  it('leaves no temporary file behind, and the lock is whole the moment it exists', () => {
    const lock = acquireAuditLock(path, env({ pid: 4242 }));
    expect(readdirSync(join(dir, 'nested'))).toEqual(['audit.jsonl.lock']);
    expect(holderOf().pid).toBe(4242);
    lock.release();
  });

  it('never moves a live lock that took the place of the stale one it had read', () => {
    writeLock(4242);
    // Between the read and the removal another process took over: the lock at the path is
    // now a live one, and the takeover finds that out under its queue and leaves it be.
    const isAlive = (pid: number): boolean => {
      if (pid !== 4242) return pid === 7;
      writeLock(7, '2026-11-22T11:00:00.000Z');
      return false;
    };

    expect(() => acquireAuditLock(path, env({ pid: 5000, isAlive }))).toThrow(
      /already being written by process 7/,
    );
    expect(holderOf().pid).toBe(7);
    expect(readdirSync(join(dir, 'nested'))).toEqual(['audit.jsonl.lock']);
  });

  describe('the takeover queue', () => {
    const queuePath = (): string => `${lockPath()}.takeover`;
    const writeQueue = (pid: number, host = HOST, startedAt = '2026-11-22T09:30:00.000Z'): void =>
      writeFileSync(queuePath(), `${JSON.stringify({ pid, startedAt, host })}\n`);
    const refusalOf = (environment: ReturnType<typeof env>): CliError => {
      try {
        acquireAuditLock(path, environment);
      } catch (caught) {
        return caught as CliError;
      }
      throw new Error('expected the start to be refused');
    };

    it('clears a queue file whose owner died inside it, and takes the lock over', () => {
      writeLock(4242);
      writeQueue(8888);

      const lock = acquireAuditLock(path, env({ pid: 5000, isAlive: () => false }));

      expect(lock.tookOverFrom?.pid).toBe(4242);
      expect(holderOf().pid).toBe(5000);
      expect(() => statSync(queuePath())).toThrow();
      lock.release();
      expect(readdirSync(join(dir, 'nested'))).toEqual([]);
    });

    it('clears a queue file that names this very pid: an earlier process had it', () => {
      writeLock(4242);
      writeQueue(5000);

      const lock = acquireAuditLock(path, env({ pid: 5000, isAlive: (pid) => pid === 5000 }));

      expect(lock.tookOverFrom?.pid).toBe(4242);
      expect(() => statSync(queuePath())).toThrow();
      lock.release();
    });

    it('waits behind a live owner, then refuses on a queue that never frees', () => {
      writeLock(4242);
      writeQueue(8888);

      const refusal = refusalOf(env({ pid: 5000, isAlive: (pid) => pid === 8888 }));

      expect(refusal.exitCode).toBe(EXIT.runtime);
      expect(refusal.message).toContain('process 8888');
      expect(refusal.message).toContain('taking over the audit lock');
      expect(refusal.hints.join(' ')).toContain(`delete ${queuePath()} by hand`);
      // Nothing was removed on the way.
      expect(holderOf().pid).toBe(4242);
      expect(readFileSync(queuePath(), 'utf8')).toContain('8888');
    }, 15_000);

    it('never clears the queue file of another host, and says how to by hand', () => {
      writeLock(4242);
      writeQueue(1, 'host-b');

      const refusal = refusalOf(env({ pid: 1, isAlive: () => false }));

      expect(refusal.exitCode).toBe(EXIT.runtime);
      expect(refusal.message).toContain('host-b');
      expect(refusal.hints.join(' ')).toContain(`delete ${queuePath()} by hand`);
      expect(readFileSync(queuePath(), 'utf8')).toContain('host-b');
      expect(holderOf().pid).toBe(4242);
    });

    it('refuses a queue file it cannot read instead of guessing', () => {
      writeLock(4242);
      writeFileSync(queuePath(), '');

      const refusal = refusalOf(env({ pid: 5000, isAlive: () => false }));

      expect(refusal.exitCode).toBe(EXIT.runtime);
      expect(refusal.hints.join(' ')).toContain(`delete ${queuePath()} by hand`);
      expect(holderOf().pid).toBe(4242);
    });
  });

  it('copes with a lock that vanished between the read and the removal', () => {
    writeLock(4242);
    const isAlive = (): boolean => {
      rmSync(lockPath());
      return false;
    };

    const lock = acquireAuditLock(path, env({ pid: 5000, isAlive }));

    expect(holderOf().pid).toBe(5000);
    lock.release();
  });

  it.each([
    ['policy', 'the policy sets audit.path'],
    ['wrap-default', '--name'],
    ['serve-default', 'one serve per policy directory'],
  ] as const)('tells a refused %s start the way out that fits it', (origin, hint) => {
    const first = acquireAuditLock(path, env({ pid: 4242 }));
    let error: CliError | undefined;
    try {
      acquireAuditLock(path, env({ pid: 5000, isAlive: () => true }), origin);
    } catch (caught) {
      error = caught as CliError;
    }
    expect(error?.hints.join(' ')).toContain(hint);
    if (origin !== 'policy') expect(error?.hints.join(' ')).not.toContain('leave audit.path out');
    first.release();
  });

  it('refuses a lock file it cannot read instead of guessing', () => {
    mkdirSync(join(dir, 'nested'), { recursive: true });
    writeFileSync(lockPath(), 'not a lock');
    expect(() => acquireAuditLock(path, env({ pid: 5000, isAlive: () => false }))).toThrow(
      /cannot be read/,
    );
    expect(readFileSync(lockPath(), 'utf8')).toBe('not a lock');
  });

  it('does not delete a lock that is no longer its own', () => {
    const lock = acquireAuditLock(path, env({ pid: 4242 }));
    writeLock(7, '2026-11-22T11:00:00.000Z');
    lock.release();
    expect(holderOf().pid).toBe(7);
  });

  it('is taken before the tail is read: a log that cannot be continued still ends unlocked', () => {
    session(1);
    appendFileSync(path, 'half a record');
    expect(() =>
      openAudit({ path, auditKey: 'k', checkpointEvery: 100, checkpoint: undefined }, env()),
    ).toThrow(/cannot be continued/);
    expect(() => statSync(lockPath())).toThrow();
  });

  it('refuses a second writer before it reads the tail', () => {
    const first = openAudit(
      { path, auditKey: 'k', checkpointEvery: 100, checkpoint: undefined },
      env({ pid: 4242 }),
    );
    first.writer.record(fields(0), 'raw');
    // The file now ends in a record; a second opener that read the tail would see it.
    // It is refused on the lock, with the lock's message, not the chain's.
    expect(() =>
      openAudit(
        { path, auditKey: 'k', checkpointEvery: 100, checkpoint: undefined },
        env({ pid: 5000, isAlive: () => true }),
      ),
    ).toThrow(/already being written/);
    first.lock.release();
    const second = openAudit(
      { path, auditKey: 'k', checkpointEvery: 100, checkpoint: undefined },
      env(),
    );
    expect(second.writer.count).toBe(1);
    second.lock.release();
  });
});

describe('reportLockTakeover', () => {
  it('writes a diagnostic line and a security event', () => {
    const out = vi.fn();
    const emit = vi.fn();
    reportLockTakeover(
      { pid: 4242, startedAt: '2026-11-22T09:00:00.000Z', host: 'host-a' },
      '/x/audit.jsonl',
      out,
      { emit, flush: async () => {} } as never,
      () => 99,
      'sess',
      'echo',
    );
    expect(out).toHaveBeenCalledWith(
      'audit_lock_taken_over',
      expect.objectContaining({
        path: '/x/audit.jsonl',
        previousPid: 4242,
        previousHost: 'host-a',
      }),
    );
    expect(emit).toHaveBeenCalledWith(
      expect.objectContaining({
        type: 'security_event',
        action: 'lock_taken_over',
        at: 99,
        sessionId: 'sess',
        serverName: 'echo',
      }),
    );
  });
});

describe('where an audit log goes', () => {
  it('uses the policy path when it sets one, resolved against the policy directory', () => {
    expect(resolveAuditPath('/etc/app', 'logs/a.jsonl', { via: 'serve' })).toBe(
      '/etc/app/logs/a.jsonl',
    );
    expect(resolveAuditPath('/etc/app', '/var/log/a.jsonl', { via: 'wrap', serverName: 'x' })).toBe(
      '/var/log/a.jsonl',
    );
  });

  it('gives a wrap server its own file and serve a fixed one when the policy sets none', () => {
    expect(resolveAuditPath('/etc/app', undefined, { via: 'wrap', serverName: 'mail' })).toBe(
      '/etc/app/.mcpguard/audit-mail.jsonl',
    );
    expect(resolveAuditPath('/etc/app', undefined, { via: 'serve' })).toBe(
      '/etc/app/.mcpguard/audit.jsonl',
    );
  });

  const hash8 = (name: string): string =>
    createHash('sha256').update(name).digest('hex').slice(0, 8);

  it.each([
    ['../../etc/passwd', `audit-.._.._etc_passwd-${hash8('../../etc/passwd')}.jsonl`],
    ['a b/c', `audit-a_b_c-${hash8('a b/c')}.jsonl`],
    ['', `audit-server-${hash8('')}.jsonl`],
  ])('keeps the server name %j inside the log directory', (name, file) => {
    expect(wrapAuditFileName(name)).toBe(file);
    expect(resolveAuditPath('/etc/app', undefined, { via: 'wrap', serverName: name })).toBe(
      `/etc/app/.mcpguard/${file}`,
    );
  });

  it('caps a long server name, and tells it from another that is cut at the same place', () => {
    const long = wrapAuditFileName('x'.repeat(500));
    expect(long.length).toBeLessThanOrEqual(
      'audit-'.length + 64 + '-'.length + 8 + '.jsonl'.length,
    );
    expect(long).not.toBe(wrapAuditFileName(`${'x'.repeat(499)}y`));
    expect(long).toBe(`audit-${'x'.repeat(64)}-${hash8('x'.repeat(500))}.jsonl`);
  });

  it('leaves the file name of a name that needs no change as it was', () => {
    for (const name of ['mail', 'a_b', 'a.b-c', 'x'.repeat(64), '..']) {
      expect(wrapAuditFileName(name)).toBe(`audit-${name}.jsonl`);
    }
  });

  it('gives a/b, a_b and a b a file each, whichever way round they are asked', () => {
    const files = ['a/b', 'a_b', 'a b'].map(wrapAuditFileName);
    expect(new Set(files).size).toBe(3);
    // The plain name keeps its plain file; the two that were changed carry their hash.
    expect(files).toEqual([
      `audit-a_b-${hash8('a/b')}.jsonl`,
      'audit-a_b.jsonl',
      `audit-a_b-${hash8('a b')}.jsonl`,
    ]);
  });
});

describe('three wrap servers whose names differ only in characters a file name cannot hold', () => {
  const names = ['a/b', 'a_b', 'a b'];

  it('write three logs at once, none refused by the lock, and `audit verify --server` finds each', async () => {
    writeFileSync(join(dir, 'guardpolicy.yaml'), 'version: 1\n');
    const opened = names.map((serverName) =>
      openAudit(
        {
          path: resolveAuditPath(dir, undefined, { via: 'wrap', serverName }),
          auditKey: 'k',
          checkpointEvery: 1000,
          checkpoint: undefined,
        },
        undefined,
        'wrap-default',
      ),
    );
    try {
      opened.forEach((entry, index) => {
        entry.writer.record({ ...fields(0), serverName: names[index] as string }, 'raw');
      });
    } finally {
      for (const entry of opened) {
        entry.writer.finalCheckpoint();
        entry.lock.release();
      }
    }
    expect(readdirSync(join(dir, '.mcpguard')).sort()).toEqual(names.map(wrapAuditFileName).sort());

    for (const name of names) {
      const stdout = new StringWriter();
      const stderr = new StringWriter();
      const code = await run({
        argv: ['audit', 'show', '--server', name],
        stdout,
        stderr,
        env: { PATH: process.env.PATH },
        cwd: dir,
      });
      expect(code, stderr.text).toBe(EXIT.ok);
      // Each name reads its own log: the one record in it carries that name.
      expect(stdout.text).toContain(`#0`);
      expect(stdout.text).toContain(`${name}__echo`);
    }
  });
});

describe('the log of a wrap without --name', () => {
  const file = (command: string, ...args: string[]): string =>
    derivedWrapAuditFileName({ command, args });

  it('is the command base name and the first 8 hex of the argv hash', () => {
    const argv = JSON.stringify(['/usr/local/bin/mail-server', '--port', '1']);
    const hash = createHash('sha256').update(argv).digest('hex').slice(0, 8);
    expect(file('/usr/local/bin/mail-server', '--port', '1')).toBe(
      `audit-mail-server-${hash}.jsonl`,
    );
  });

  it('takes the script of a launcher as the base name', () => {
    expect(file('node', '--import', 'x', '/srv/app/echo-server.mjs')).toMatch(
      /^audit-echo-server-[0-9a-f]{8}\.jsonl$/,
    );
    expect(file('npx', '-y', '@scope/server-files')).toMatch(
      /^audit-server-files-[0-9a-f]{8}\.jsonl$/,
    );
    expect(file('python3', '-m')).toMatch(/^audit-python3-[0-9a-f]{8}\.jsonl$/);
  });

  it('never puts a secret from the arguments into the name', () => {
    const secret = 'hunter2-s3cret';
    const names = [
      file('env', `DB_PASSWORD=${secret}`, 'uvx', 'mcp-server-postgres'),
      file('env', `KEY=${secret}`, 'npx', '-y', 'pkg'),
      file('env', `KEY=${secret}`, 'my-mcp'),
      file('env', '-i', `KEY=${secret}`, 'my-mcp'),
      file('env', `KEY=${secret}`),
      file('env', '-u', secret, 'my-mcp'),
      file('sh', '-c', `KEY=${secret} my-mcp`),
      file('bash', '-c', `exec my-mcp ${secret}`),
      file('node', '--token', secret),
      file('npx', '--api-key', secret, 'pkg'),
      file('python3', '-c', `print("${secret}")`),
      file('node', '-e', `x=${secret}`),
    ];
    for (const name of names) {
      expect(name).not.toContain('hunter2');
      expect(name).not.toContain('s3cret');
      expect(name).toMatch(/^audit-[A-Za-z0-9._-]+-[0-9a-f]{8}\.jsonl$/);
    }
    // The hash still covers the whole argv, so the files differ.
    expect(new Set(names).size).toBe(names.length);
  });

  it('names a program run through env or a shell after the program', () => {
    expect(file('env', 'KEY=v', 'my-mcp')).toMatch(/^audit-my-mcp-[0-9a-f]{8}\.jsonl$/);
    expect(file('env', 'KEY=v', 'npx', '-y', '@scope/server-files')).toMatch(
      /^audit-server-files-[0-9a-f]{8}\.jsonl$/,
    );
    expect(file('env', 'KEY=v', 'node', 'srv/app.mjs')).toMatch(/^audit-app-[0-9a-f]{8}\.jsonl$/);
    expect(file('sh', 'start.sh')).toMatch(/^audit-start-[0-9a-f]{8}\.jsonl$/);
    expect(file('sh', '-c', 'my-mcp')).toMatch(/^audit-sh-[0-9a-f]{8}\.jsonl$/);
    expect(file('env')).toMatch(/^audit-env-[0-9a-f]{8}\.jsonl$/);
  });

  it('differs for different arguments and is the same for the same command', () => {
    expect(file('node', 'a.mjs')).not.toBe(file('node', 'b.mjs'));
    expect(file('node', 'a.mjs', '--x')).not.toBe(file('node', 'a.mjs'));
    expect(file('node', 'a.mjs')).toBe(file('node', 'a.mjs'));
  });

  it('stays a file name whatever the command holds, and resolves under .mcpguard', () => {
    const name = file('../../bin/we ird', 'x');
    expect(name).toMatch(/^audit-we_ird-[0-9a-f]{8}\.jsonl$/);
    expect(
      resolveAuditPath('/etc/app', undefined, {
        via: 'wrap',
        unnamed: { command: 'node', args: ['a.mjs'] },
      }),
    ).toBe(`/etc/app/.mcpguard/${file('node', 'a.mjs')}`);
    // A path the policy sets still wins.
    expect(
      resolveAuditPath('/etc/app', 'x.jsonl', {
        via: 'wrap',
        unnamed: { command: 'node', args: [] },
      }),
    ).toBe('/etc/app/x.jsonl');
  });
});
