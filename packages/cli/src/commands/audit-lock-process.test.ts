import { type ChildProcess, spawn, spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  statSync,
  writeFileSync,
} from 'node:fs';
import { hostname, tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { Client, StreamableHTTPClientTransport } from '@modelcontextprotocol/client';
import { StdioClientTransport } from '@modelcontextprotocol/client/stdio';
import { verifyChain } from '@tunedness/mcpguard-core';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';

/**
 * ADR-004, 2026-11-22 amendment "single-writer lock", end to end with the built
 * binary: processes that do not share an `audit.path` write their own logs side by
 * side; a log has one writer at a time, so a second process on the same path is
 * refused and leaves the file alone; a process that was killed leaves a lock the next
 * start takes over; and a `serve` session that ends between two periodic checkpoints
 * still publishes its last one.
 */

const HERE = dirname(fileURLToPath(import.meta.url));
const MAIN = join(HERE, '..', '..', 'dist', 'main.js');
const ECHO = join(HERE, '..', 'testing', 'fixtures', 'echo-server.mjs');

let root: string;
const children: ChildProcess[] = [];

beforeAll(() => {
  root = mkdtempSync(join(tmpdir(), 'mcpguard-lock-'));
});
afterAll(() => {
  for (const child of children.splice(0)) child.kill('SIGKILL');
  rmSync(root, { recursive: true, force: true });
});

const SHARED_POLICY = 'version: 1\naudit:\n  path: .mcpguard/shared.jsonl\n';

function scenario(name: string, policy = 'version: 1\n'): string {
  const cwd = join(root, name);
  mkdirSync(cwd, { recursive: true });
  writeFileSync(join(cwd, 'guardpolicy.yaml'), policy);
  return cwd;
}

const logOf = (cwd: string, file: string): string => join(cwd, '.mcpguard', file);
const recordsOf = (cwd: string, file: string): { seq: number; hash: string }[] =>
  readFileSync(logOf(cwd, file), 'utf8')
    .split('\n')
    .filter((line) => line !== '')
    .map((line) => JSON.parse(line));

function main(cwd: string, ...args: string[]) {
  return spawnSync('node', [MAIN, ...args], {
    cwd,
    encoding: 'utf8',
    input: '',
    timeout: 20_000,
  });
}

async function waitFor(what: string, until: () => boolean, ms = 10_000): Promise<void> {
  const deadline = Date.now() + ms;
  while (!until()) {
    if (Date.now() > deadline) throw new Error(`timed out waiting for ${what}`);
    await new Promise((resolve) => setTimeout(resolve, 25));
  }
}

const isAlive = (pid: number): boolean => {
  try {
    process.kill(pid, 0);
    return true;
  } catch {
    return false;
  }
};

/** A running `wrap` with one call made through it. */
interface Wrapped {
  readonly client: Client;
  readonly pid: number;
  stderr(): string;
  close(): Promise<void>;
}

/** `name` undefined runs `wrap` without `--name`, the server called "server". */
async function openWrap(
  cwd: string,
  name: string | undefined,
  nodeArgs: string[] = [],
  /** Words in front of `node`, e.g. `env KEY=value`. */
  prefix: string[] = [],
): Promise<Wrapped> {
  const transport = new StdioClientTransport({
    command: 'node',
    args: [
      MAIN,
      'wrap',
      ...(name === undefined ? [] : ['--name', name]),
      '--',
      ...prefix,
      'node',
      ...nodeArgs,
      ECHO,
    ],
    cwd,
    stderr: 'pipe',
  });
  let stderr = '';
  transport.stderr?.on('data', (chunk: Buffer) => {
    stderr += chunk.toString('utf8');
  });
  const client = new Client({ name: 'lock-test', version: '0.0.0' });
  await client.connect(transport);
  const pid = transport.pid;
  if (pid === null) throw new Error('the wrap process has no pid');
  await client.callTool({ name: 'echo', arguments: { text: 'a clean result' } });
  return {
    client,
    pid,
    stderr: () => stderr,
    close: async () => {
      await client.close().catch(() => {});
      await waitFor('the wrap process to exit', () => !isAlive(pid));
    },
  };
}

/** A running `serve`, started and ready. */
interface Served {
  readonly child: ChildProcess;
  readonly url: string;
  stderr(): string;
  stop(): Promise<void>;
}

async function startServe(cwd: string, name: string): Promise<Served> {
  const child = spawn('node', [MAIN, 'serve', '--name', name, '--port', '0', '--', 'node', ECHO], {
    cwd,
    stdio: ['ignore', 'ignore', 'pipe'],
  });
  children.push(child);
  const exited = new Promise<number | null>((resolve) => child.once('exit', resolve));
  let seen = '';
  const url = await new Promise<string>((resolve, reject) => {
    const timer = setTimeout(() => reject(new Error(`timed out; saw: ${seen}`)), 20_000);
    child.stderr?.on('data', (chunk: Buffer) => {
      seen += chunk.toString('utf8');
      const line = seen.split('\n').find((l) => l.includes('"serve_started"'));
      if (line !== undefined) {
        clearTimeout(timer);
        const started = JSON.parse(line.replace('[mcpguard] ', '')) as {
          servers: { url: string }[];
        };
        resolve((started.servers[0] as { url: string }).url);
      }
    });
    child.once('exit', (code) => {
      clearTimeout(timer);
      reject(new Error(`exited ${code}; saw: ${seen}`));
    });
  });
  return {
    child,
    url,
    stderr: () => seen,
    stop: async () => {
      child.kill('SIGTERM');
      await exited;
    },
  };
}

async function callOverHttp(url: string): Promise<void> {
  const client = new Client({ name: 'lock-test', version: '1.0.0' });
  try {
    await client.connect(new StreamableHTTPClientTransport(new URL(url)));
    await client.callTool({ name: 'echo', arguments: { text: 'a clean result' } });
  } finally {
    await client.close().catch(() => {});
  }
}

describe('a policy that sets no audit.path', () => {
  it('lets two wrap servers run at once, each on its own log, both verifiable by --server', async () => {
    const cwd = scenario('own-logs');
    const alpha = await openWrap(cwd, 'alpha');
    const beta = await openWrap(cwd, 'beta');
    try {
      // While they run each holds its own lock; neither is refused.
      expect(existsSync(`${logOf(cwd, 'audit-alpha.jsonl')}.lock`)).toBe(true);
      expect(existsSync(`${logOf(cwd, 'audit-beta.jsonl')}.lock`)).toBe(true);
    } finally {
      await alpha.close();
      await beta.close();
    }

    expect(readdirSync(join(cwd, '.mcpguard')).sort()).toEqual([
      'audit-alpha.jsonl',
      'audit-beta.jsonl',
    ]);
    for (const name of ['alpha', 'beta']) {
      const records = recordsOf(cwd, `audit-${name}.jsonl`);
      expect(records.length).toBeGreaterThan(0);
      expect(verifyChain(records as never).ok).toBe(true);
      const verify = main(cwd, 'audit', 'verify', '--server', name);
      expect(verify.stdout).toContain('audit chain intact');
      expect(verify.status).toBe(0);
    }

    // Two logs and no name: the command says which, rather than picking one.
    const ambiguous = main(cwd, 'audit', 'verify');
    expect(ambiguous.status).toBe(2);
    expect(ambiguous.stderr).toContain('audit-alpha.jsonl');
    expect(ambiguous.stderr).toContain('--server');
  }, 60_000);

  it('gives names that differ only in characters a file name cannot hold a log each, and finds each by --server', async () => {
    const cwd = scenario('names-by-hash');
    const hash8 = (name: string): string =>
      createHash('sha256').update(name).digest('hex').slice(0, 8);
    const files = new Map([
      ['a/b', `audit-a_b-${hash8('a/b')}.jsonl`],
      ['a_b', 'audit-a_b.jsonl'],
      ['a b', `audit-a_b-${hash8('a b')}.jsonl`],
    ]);
    const running: Wrapped[] = [];
    try {
      // All three at once: before the file names told them apart, the second was refused.
      for (const name of files.keys()) running.push(await openWrap(cwd, name));
    } finally {
      for (const wrapped of running) await wrapped.close();
    }

    expect(readdirSync(join(cwd, '.mcpguard')).sort()).toEqual([...files.values()].sort());
    for (const [name, file] of files) {
      const records = recordsOf(cwd, file);
      expect(records.length).toBeGreaterThan(0);
      expect(
        records.every((record) => (record as { serverName?: string }).serverName === name),
      ).toBe(true);
      const verify = main(cwd, 'audit', 'verify', '--server', name);
      expect(verify.stdout).toContain('audit chain intact');
      expect(verify.status).toBe(0);
    }
  }, 60_000);

  it('gives two wraps without --name and with different commands a log each, and says which', async () => {
    const cwd = scenario('unnamed-different');
    const one = await openWrap(cwd, undefined);
    const two = await openWrap(cwd, undefined, ['--no-warnings']);
    try {
      for (const run of [one, two]) {
        expect(run.stderr()).toContain('"event":"audit_path"');
        expect(run.stderr()).toContain('audit-echo-server-');
      }
    } finally {
      await one.close();
      await two.close();
    }
    const logs = readdirSync(join(cwd, '.mcpguard')).sort();
    expect(logs).toHaveLength(2);
    for (const log of logs) {
      expect(log).toMatch(/^audit-echo-server-[0-9a-f]{8}\.jsonl$/);
      const verify = main(cwd, 'audit', 'verify', join('.mcpguard', log));
      expect(verify.stdout).toContain('audit chain intact');
      expect(verify.status).toBe(0);
    }
    // The server is still called "server" in the records, whatever the file is called.
    const first = JSON.parse(
      readFileSync(logOf(cwd, logs[0] as string), 'utf8').split('\n')[0] as string,
    );
    expect(first.serverName).toBe('server');
  }, 60_000);

  it('keeps a secret handed to the upstream through env out of the log name and the stderr', async () => {
    const cwd = scenario('unnamed-env-secret');
    const run = await openWrap(cwd, undefined, [], ['env', 'API_KEY=hunter2-s3cret']);
    try {
      expect(run.stderr()).toContain('"event":"audit_path"');
      expect(run.stderr()).toContain('audit-echo-server-');
      expect(run.stderr()).not.toContain('hunter2');
      expect(run.stderr()).not.toContain('s3cret');
    } finally {
      await run.close();
    }
    const [log, ...rest] = readdirSync(join(cwd, '.mcpguard')).filter((f) => f.endsWith('.jsonl'));
    expect(rest).toEqual([]);
    expect(log).toMatch(/^audit-echo-server-[0-9a-f]{8}\.jsonl$/);
    expect(readdirSync(join(cwd, '.mcpguard')).join('\n')).not.toContain('hunter2');
  }, 60_000);

  it('refuses a second wrap without --name and with the same command, and says to name it', async () => {
    const cwd = scenario('unnamed-same');
    const first = await openWrap(cwd, undefined);
    try {
      const [log] = readdirSync(join(cwd, '.mcpguard')).filter((f) => f.endsWith('.jsonl'));
      const file = logOf(cwd, log as string);
      const size = statSync(file).size;
      const second = main(cwd, 'wrap', '--', 'node', ECHO);
      expect(second.status).toBe(70);
      expect(second.stderr).toContain('already being written by process');
      expect(second.stderr).toContain('--name');
      expect(second.stderr).not.toContain('leave audit.path out');
      expect(statSync(file).size).toBe(size);
      // Naming it is the way out, and it works.
      const named = await openWrap(cwd, 'second');
      await named.close();
    } finally {
      await first.close();
    }
  }, 60_000);

  it('finds the only log without being told which', async () => {
    const cwd = scenario('only-log');
    await (await openWrap(cwd, 'solo')).close();
    const verify = main(cwd, 'audit', 'verify');
    expect(verify.stdout).toContain('audit chain intact');
    expect(verify.status).toBe(0);
    const unknown = main(cwd, 'audit', 'verify', '--server', 'nobody');
    expect(unknown.status).toBe(2);
    expect(unknown.stderr).toContain('audit log not found');
  }, 60_000);

  it('gives serve .mcpguard/audit.jsonl, beside a wrap server on its own file', async () => {
    const cwd = scenario('serve-and-wrap');
    const served = await startServe(cwd, 'echo');
    const wrapped = await openWrap(cwd, 'echo');
    try {
      await callOverHttp(served.url);
    } finally {
      await wrapped.close();
      await served.stop();
    }
    expect(readdirSync(join(cwd, '.mcpguard')).sort()).toEqual(['audit-echo.jsonl', 'audit.jsonl']);
  }, 60_000);
});

describe('a log shared by an explicit audit.path', () => {
  it.each([
    ['wrap', ['wrap', '--name', 'echo', '--', 'node', ECHO]],
    ['serve', ['serve', '--name', 'echo', '--port', '0', '--', 'node', ECHO]],
  ] as const)(
    'refuses a second %s while a wrap holds it, and leaves the file alone',
    async (_mode, args) => {
      const cwd = scenario(`shared-${_mode}`, SHARED_POLICY);
      const first = await openWrap(cwd, 'echo');
      try {
        const file = logOf(cwd, 'shared.jsonl');
        const size = statSync(file).size;
        const before = readFileSync(file);

        const second = main(cwd, ...args);

        expect(second.status).not.toBe(0);
        expect(second.status).toBe(70);
        expect(second.stderr).toContain('already being written by process');
        expect(second.stderr).toContain(String(first.pid));
        expect(second.stdout).toBe('');
        expect(statSync(file).size).toBe(size);
        expect(readFileSync(file).equals(before)).toBe(true);
        // The refusal did not take the first one's lock with it.
        expect(existsSync(`${file}.lock`)).toBe(true);
      } finally {
        await first.close();
      }
      expect(existsSync(`${logOf(cwd, 'shared.jsonl')}.lock`)).toBe(false);
    },
    60_000,
  );

  it('refuses a wrap while a serve holds it', async () => {
    const cwd = scenario('shared-serve-first', SHARED_POLICY);
    const served = await startServe(cwd, 'echo');
    try {
      await callOverHttp(served.url);
      const file = logOf(cwd, 'shared.jsonl');
      const size = statSync(file).size;
      const second = main(cwd, 'wrap', '--name', 'echo', '--', 'node', ECHO);
      expect(second.status).toBe(70);
      expect(second.stderr).toContain('already being written by process');
      expect(statSync(file).size).toBe(size);
    } finally {
      await served.stop();
    }
  }, 60_000);

  it('is free again once the holder ended, and the chain carries on from it', async () => {
    const cwd = scenario('shared-sequential', SHARED_POLICY);
    await (await openWrap(cwd, 'echo')).close();
    const afterFirst = recordsOf(cwd, 'shared.jsonl').length;
    await (await openWrap(cwd, 'echo')).close();
    const records = recordsOf(cwd, 'shared.jsonl');
    expect(records.length).toBeGreaterThan(afterFirst);
    expect(verifyChain(records as never).ok).toBe(true);
    expect(main(cwd, 'audit', 'verify').status).toBe(0);
  }, 60_000);
});

describe('a process that was killed', () => {
  it('leaves a lock the next start takes over, and the chain still verifies', async () => {
    const cwd = scenario('kill-9', SHARED_POLICY);
    const doomed = await openWrap(cwd, 'echo');
    const file = logOf(cwd, 'shared.jsonl');
    const recordsBefore = recordsOf(cwd, 'shared.jsonl').length;
    expect(recordsBefore).toBeGreaterThan(0);

    process.kill(doomed.pid, 'SIGKILL');
    await waitFor('the killed wrap to be gone', () => !isAlive(doomed.pid));
    // Nothing released it: this is the lock a crash leaves.
    expect(existsSync(`${file}.lock`)).toBe(true);

    const next = await openWrap(cwd, 'echo');
    try {
      expect(next.stderr()).toContain('"event":"audit_lock_taken_over"');
      expect(next.stderr()).toContain(`"previousPid":${doomed.pid}`);
    } finally {
      await next.close();
    }

    const records = recordsOf(cwd, 'shared.jsonl');
    expect(records.length).toBeGreaterThan(recordsBefore);
    expect(records.map((r) => r.seq)).toEqual(records.map((_, i) => i));
    expect(verifyChain(records as never).ok).toBe(true);
    const verify = main(cwd, 'audit', 'verify');
    expect(verify.stdout).toContain('audit chain intact');
    expect(verify.status).toBe(0);
    expect(existsSync(`${file}.lock`)).toBe(false);
  }, 60_000);
});

describe('a lock left by another process', () => {
  const lockFor = (cwd: string): string => `${logOf(cwd, 'shared.jsonl')}.lock`;

  it('is never taken over when it belongs to another host, and the start says how to clear it', async () => {
    const cwd = scenario('foreign-host', SHARED_POLICY);
    mkdirSync(join(cwd, '.mcpguard'), { recursive: true });
    // A pid that is certainly not running here says nothing about a process on another host.
    const lock = `${JSON.stringify({ pid: 1, startedAt: '2026-11-22T09:00:00.000Z', host: 'some-other-host' })}\n`;
    writeFileSync(lockFor(cwd), lock);

    const result = main(cwd, 'wrap', '--name', 'echo', '--', 'node', ECHO);

    expect(result.status).toBe(70);
    expect(result.stderr).toContain('some-other-host');
    expect(result.stderr).toContain('by hand');
    expect(result.stdout).toBe('');
    expect(readFileSync(lockFor(cwd), 'utf8')).toBe(lock);
    expect(existsSync(logOf(cwd, 'shared.jsonl'))).toBe(false);
  }, 30_000);

  it('is taken over when it is an old one of this host, and the chain verifies', async () => {
    const cwd = scenario('same-host-stale', SHARED_POLICY);
    // A pid that has just ended, on this host.
    const gone = spawn('node', ['-e', '']);
    const deadPid = gone.pid as number;
    await new Promise((resolve) => gone.once('exit', resolve));
    await waitFor('the pid to be gone', () => !isAlive(deadPid));
    mkdirSync(join(cwd, '.mcpguard'), { recursive: true });
    writeFileSync(
      lockFor(cwd),
      `${JSON.stringify({ pid: deadPid, startedAt: '2026-11-22T09:00:00.000Z', host: hostname() })}\n`,
    );

    const run = await openWrap(cwd, 'echo');
    try {
      expect(run.stderr()).toContain('"event":"audit_lock_taken_over"');
      expect(run.stderr()).toContain(`"previousPid":${deadPid}`);
    } finally {
      await run.close();
    }
    expect(main(cwd, 'audit', 'verify').status).toBe(0);
    expect(existsSync(lockFor(cwd))).toBe(false);
  }, 60_000);
});

describe('a takeover that was cut short', () => {
  it('leaves a queue file the next start clears, and the start takes the lock over', async () => {
    const cwd = scenario('dead-takeover', SHARED_POLICY);
    const gone = spawn('node', ['-e', '']);
    const deadPid = gone.pid as number;
    await new Promise((resolve) => gone.once('exit', resolve));
    await waitFor('the pid to be gone', () => !isAlive(deadPid));
    mkdirSync(join(cwd, '.mcpguard'), { recursive: true });
    const holder = JSON.stringify({
      pid: deadPid,
      startedAt: '2026-11-22T09:00:00.000Z',
      host: hostname(),
    });
    const lock = `${logOf(cwd, 'shared.jsonl')}.lock`;
    writeFileSync(lock, `${holder}\n`);
    // The process that was taking the lock over died holding the queue.
    writeFileSync(`${lock}.takeover`, `${holder}\n`);

    const run = await openWrap(cwd, 'echo');
    try {
      expect(run.stderr()).toContain('"event":"audit_lock_taken_over"');
    } finally {
      await run.close();
    }
    expect(existsSync(`${lock}.takeover`)).toBe(false);
    expect(existsSync(lock)).toBe(false);
    expect(main(cwd, 'audit', 'verify').status).toBe(0);
  }, 60_000);
});

describe('serve at shutdown', () => {
  it('publishes the last checkpoint of a session shorter than checkpoint_every', async () => {
    const cwd = scenario('serve-final-checkpoint', 'version: 1\naudit:\n  checkpoint_every: 100\n');
    const served = await startServe(cwd, 'echo');
    await callOverHttp(served.url);
    await served.stop();

    const records = recordsOf(cwd, 'audit.jsonl');
    expect(records.length).toBeGreaterThan(0);
    expect(records.length).toBeLessThan(100);
    const last = records[records.length - 1] as { seq: number; hash: string };

    const checkpoints = served
      .stderr()
      .split('\n')
      .filter((line) => line.includes('"event":"audit_checkpoint"'))
      .map((line) => JSON.parse(line.replace('[mcpguard] ', '')) as { seq: number; head: string });
    expect(checkpoints).toHaveLength(1);
    expect(checkpoints[0]).toEqual({
      event: 'audit_checkpoint',
      seq: last.seq,
      head: last.hash,
    });
    // And the log is free for the next process.
    expect(existsSync(`${logOf(cwd, 'audit.jsonl')}.lock`)).toBe(false);
  }, 60_000);

  it('publishes nothing when the session wrote nothing', async () => {
    const cwd = scenario('serve-quiet', 'version: 1\naudit:\n  checkpoint_every: 100\n');
    const served = await startServe(cwd, 'echo');
    await served.stop();
    expect(served.stderr()).not.toContain('"event":"audit_checkpoint"');
  }, 60_000);
});
