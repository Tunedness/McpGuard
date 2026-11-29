import { type ChildProcess, spawn, spawnSync } from 'node:child_process';
import { createSocket } from 'node:dgram';
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { afterAll, afterEach, beforeAll, describe, expect, it } from 'vitest';

/**
 * How `wrap` ends, over real processes and the built binary.
 *
 * A real MCP client ends a connection by closing the server's stdin. The SDK's
 * stdio server transport listens for data and never for the end of its input, so
 * `wrap` used to sit there with its child, in either era, until something killed
 * it. These tests drive the binary the way such a client does: write the
 * messages, close stdin, and require the process to leave by itself, take its
 * child with it, and leave an audit log `audit verify` accepts. They also pin the
 * opposite end: a wrapped server that goes away on its own takes `wrap` with it.
 *
 * Process lifetime is the test's own business: every `wrap` is killed in
 * `afterEach` and every child pid the preload recorded is killed in `afterAll`,
 * so a failing run leaves nothing behind.
 */

const HERE = dirname(fileURLToPath(import.meta.url));
const MAIN = join(HERE, '..', '..', 'dist', 'main.js');
const FIXTURES = join(HERE, '..', 'testing', 'fixtures');
const ECHO = join(FIXTURES, 'echo-server.mjs');
const CRASH = join(FIXTURES, 'crash-server.mjs');
const SLOW = join(FIXTURES, 'slow-server.mjs');

/** The longest `wrap` may take to leave once its client has gone. */
const LEAVE_WITHIN_MS = 15_000;

const LEGACY_META = { name: 'eof-test', version: '0.0.0' };
const MODERN_META = {
  'io.modelcontextprotocol/protocolVersion': '2026-07-28',
  'io.modelcontextprotocol/clientInfo': LEGACY_META,
  'io.modelcontextprotocol/clientCapabilities': {},
};

type Era = 'legacy' | 'modern';

/** The opening and one tool call of a session in `era`, as the lines a client writes. */
function messages(era: Era, tool = 'echo', args: Record<string, unknown> = { text: 'hello' }) {
  const call = (id: number, params: Record<string, unknown>) => ({
    jsonrpc: '2.0',
    id,
    method: 'tools/call',
    params,
  });
  const lines =
    era === 'legacy'
      ? [
          {
            jsonrpc: '2.0',
            id: 1,
            method: 'initialize',
            params: { protocolVersion: '2025-11-25', capabilities: {}, clientInfo: LEGACY_META },
          },
          { jsonrpc: '2.0', method: 'notifications/initialized' },
          call(2, { name: tool, arguments: args }),
        ]
      : [
          { jsonrpc: '2.0', id: 1, method: 'server/discover', params: { _meta: MODERN_META } },
          call(2, { name: tool, arguments: args, _meta: MODERN_META }),
        ];
  return lines.map((line) => `${JSON.stringify(line)}\n`);
}

let root: string;
let preloads: { pidFile: string }[] = [];
const running: ChildProcess[] = [];

beforeAll(() => {
  root = mkdtempSync(join(tmpdir(), 'mcpguard-eof-'));
});
afterEach(() => {
  for (const child of running.splice(0)) child.kill('SIGKILL');
});
afterAll(() => {
  // A child that outlived its wrap is a failure the assertions report; this only
  // stops a failed run from leaving it running.
  for (const { pidFile } of preloads) {
    const pid = pidOf(pidFile);
    if (pid !== undefined) {
      try {
        process.kill(pid, 'SIGKILL');
      } catch {
        // Already gone, which is what the tests want.
      }
    }
  }
  preloads = [];
  rmSync(root, { recursive: true, force: true });
});

const pidOf = (pidFile: string): number | undefined =>
  existsSync(pidFile) ? Number(readFileSync(pidFile, 'utf8')) : undefined;

const alive = (pid: number): boolean => {
  try {
    process.kill(pid, 0);
    return true;
  } catch (error) {
    // Only "no such process" is gone: EPERM means it exists and is not ours to signal.
    return (error as NodeJS.ErrnoException).code !== 'ESRCH';
  }
};

/** A working directory with its own policy file, so every scenario has its own audit log. */
function scenario(name: string, policy = 'version: 1\n'): string {
  const cwd = join(root, name);
  mkdirSync(cwd, { recursive: true });
  writeFileSync(join(cwd, 'guardpolicy.yaml'), policy);
  return cwd;
}

/** The records of the scenario's audit log. */
const auditOf = (cwd: string): { seq: number; hash: string }[] =>
  readFileSync(join(cwd, '.mcpguard', 'audit-echo.jsonl'), 'utf8')
    .split('\n')
    .filter((line) => line !== '')
    .map((line) => JSON.parse(line) as { seq: number; hash: string });

/** The checkpoints a stderr stream carries. */
const checkpointsIn = (stderr: string): { seq: number; head: string }[] =>
  stderr
    .split('\n')
    .filter((line) => line.includes('"event":"audit_checkpoint"'))
    .map((line) => {
      const { seq, head } = JSON.parse(line.replace(/^\[mcpguard\] /, '')) as {
        seq: number;
        head: string;
      };
      return { seq, head };
    });

/**
 * A module run before the wrapped server that records the server's pid, and
 * optionally keeps it alive after its stdin ends, as a server that ignores the
 * end of its input does.
 */
function preload(cwd: string, options: { stubborn: boolean }): { path: string; pidFile: string } {
  const pidFile = join(cwd, 'child.pid');
  const path = join(cwd, 'preload.mjs');
  writeFileSync(
    path,
    [
      `import { writeFileSync } from 'node:fs';`,
      `writeFileSync(${JSON.stringify(pidFile)}, String(process.pid));`,
      options.stubborn ? 'setInterval(() => {}, 1000);' : '',
      '',
    ].join('\n'),
  );
  preloads.push({ pidFile });
  return { path, pidFile };
}

interface Run {
  code: number | null;
  signal: NodeJS.Signals | null;
  /** Parsed stdout frames. */
  frames: Record<string, unknown>[];
  stderr: string;
  /** Milliseconds from the moment stdin was closed (or the process started, when it never was). */
  elapsedMs: number;
  /** The recorded pid of the wrapped server, if it ever started. */
  childPid: number | undefined;
}

/**
 * Runs `wrap` around `server` and feeds it `input`. When `closeStdin` is set the
 * input is followed by the end of stdin; otherwise stdin stays open, as it does
 * for a client that is still connected.
 */
async function runWrap(options: {
  cwd: string;
  server: string;
  input: string[];
  closeStdin: boolean;
  stubborn?: boolean;
  /**
   * Instead of the client going away, the operator stops the process: this signal is sent
   * once the last request has been answered (or, with `inFlight`, once the slow server has
   * a call it has not answered yet), and each one in `followedBy` follows, `gapMs` apart.
   */
  signal?: NodeJS.Signals;
  followedBy?: NodeJS.Signals[];
  /** The pause between one signal and the next; 20 ms unless a test wants a burst. */
  gapMs?: number;
  /**
   * The client closes its end of stdout once its last request has been answered, as a client
   * that is shutting down does, and only then does the signal come (or, with `endStdinAfter`,
   * stdin end): wrap's later writes to stdout have nobody to read them.
   */
  dropStdout?: boolean;
  endStdinAfter?: boolean;
  inFlight?: boolean;
}): Promise<Run> {
  const hook = preload(options.cwd, { stubborn: options.stubborn === true });
  const child = spawn(
    'node',
    [
      MAIN,
      'wrap',
      '--name',
      'echo',
      '--',
      'node',
      '--import',
      pathToFileURL(hook.path).href,
      options.server,
    ],
    { cwd: options.cwd, stdio: ['pipe', 'pipe', 'pipe'] },
  );
  running.push(child);

  let stdout = '';
  let stderr = '';
  child.stdout.on('data', (chunk: Buffer) => {
    stdout += chunk.toString('utf8');
  });
  child.stderr.on('data', (chunk: Buffer) => {
    stderr += chunk.toString('utf8');
  });
  const exited = new Promise<{ code: number | null; signal: NodeJS.Signals | null }>((resolve) => {
    child.once('exit', (code, signal) => resolve({ code, signal }));
  });

  // One write per frame, so the client's end of stdin can fall anywhere after.
  for (const line of options.input) child.stdin.write(line);
  if (options.closeStdin) child.stdin.end();
  if (options.signal !== undefined || options.dropStdout === true) {
    // Either the call is answered, so the child is up and the record is on disk, or the
    // call has reached the slow server and is still unanswered: the signal lands on a
    // session that has something to settle.
    const ready = (): boolean =>
      options.inFlight === true
        ? existsSync(join(options.cwd, 'slow.started'))
        : stdout.includes('"id":2');
    for (let waited = 0; !ready() && waited < 10_000; waited += 25) {
      await new Promise((resolve) => setTimeout(resolve, 25));
    }
    if (!ready()) {
      child.kill('SIGKILL');
      throw new Error(`the call never got where the signal was to be sent\nstderr: ${stderr}`);
    }
  }
  if (options.dropStdout === true) {
    child.stdout.destroy();
    if (options.endStdinAfter === true) child.stdin.end();
  }
  const startedAt = Date.now();
  if (options.signal !== undefined) {
    child.kill(options.signal);
    for (const next of options.followedBy ?? []) {
      await new Promise((resolve) => setTimeout(resolve, options.gapMs ?? 20));
      child.kill(next);
    }
  }

  const timeout = new Promise<'timeout'>((resolve) =>
    setTimeout(() => resolve('timeout'), LEAVE_WITHIN_MS),
  );
  const outcome = await Promise.race([exited, timeout]);
  const elapsedMs = Date.now() - startedAt;
  if (outcome === 'timeout') {
    child.kill('SIGKILL');
    throw new Error(
      `wrap did not leave within ${LEAVE_WITHIN_MS} ms of its client going away or being signalled\nstderr: ${stderr}`,
    );
  }
  // The child must be gone by the time wrap is; give the OS a moment to reap it.
  const childPid = pidOf(hook.pidFile);
  for (let waited = 0; childPid !== undefined && alive(childPid) && waited < 2000; waited += 50) {
    await new Promise((resolve) => setTimeout(resolve, 50));
  }
  return {
    ...outcome,
    frames: stdout
      .split('\n')
      .filter((line) => line !== '')
      .map((line) => JSON.parse(line) as Record<string, unknown>),
    stderr,
    elapsedMs,
    childPid,
  };
}

const textOf = (frame: Record<string, unknown> | undefined): string =>
  ((frame?.result as { content?: { text: string }[] } | undefined)?.content?.[0]?.text ??
    '') as string;

function verify(cwd: string): { status: number | null; stdout: string } {
  const result = spawnSync('node', [MAIN, 'audit', 'verify'], { cwd, encoding: 'utf8' });
  return { status: result.status, stdout: result.stdout };
}

describe('wrap when its client closes stdin', () => {
  it.each(['legacy', 'modern'] as const)(
    '%s: answers what was asked, leaves with exit 0, takes the child with it, and leaves a verifiable log',
    async (era) => {
      const cwd = scenario(`eof-${era}`);
      const run = await runWrap({
        cwd,
        server: ECHO,
        // The call is written and stdin closed straight after: the reply is still owed
        // when the end of input arrives.
        input: messages(era),
        closeStdin: true,
      });

      expect(run.code).toBe(0);
      expect(run.signal).toBeNull();
      expect(run.elapsedMs).toBeLessThan(LEAVE_WITHIN_MS);
      // Both replies went out: the end of stdin does not cut off a request in flight.
      expect(run.frames.map((frame) => frame.id).sort()).toEqual([1, 2]);
      expect(textOf(run.frames.find((frame) => frame.id === 2))).toBe('hello');
      // Nothing but protocol frames on stdout: everything parsed above.
      expect(run.childPid).toBeDefined();
      expect(alive(run.childPid as number)).toBe(false);

      const result = verify(cwd);
      expect(result.status).toBe(0);
      expect(result.stdout).toContain('audit chain intact');
    },
    40_000,
  );

  it.each(['legacy', 'modern'] as const)(
    '%s: stops a child that ignores the end of its own stdin',
    async (era) => {
      const cwd = scenario(`stubborn-${era}`);
      const run = await runWrap({
        cwd,
        server: ECHO,
        input: messages(era),
        closeStdin: true,
        stubborn: true,
      });

      expect(run.code).toBe(0);
      expect(textOf(run.frames.find((frame) => frame.id === 2))).toBe('hello');
      // The child kept itself alive; wrap asked, waited, and ended it.
      expect(run.childPid).toBeDefined();
      expect(alive(run.childPid as number)).toBe(false);
      expect(verify(cwd).status).toBe(0);
    },
    40_000,
  );

  it('leaves at once when stdin ends before the client said anything', async () => {
    const cwd = scenario('eof-silent');
    const run = await runWrap({ cwd, server: ECHO, input: [], closeStdin: true });

    expect(run.code).toBe(0);
    expect(run.frames).toEqual([]);
    // Nothing is spawned until the client names an era.
    expect(run.childPid).toBeUndefined();
  }, 30_000);
});

describe('the checkpoint a session ends with', () => {
  it('publishes the chain head at the end, even though checkpoint_every was not reached', async () => {
    // The default is one checkpoint per 100 records; this session writes one.
    const cwd = scenario('final-checkpoint');
    const run = await runWrap({ cwd, server: ECHO, input: messages('legacy'), closeStdin: true });

    expect(run.code).toBe(0);
    const records = auditOf(cwd);
    expect(records).toHaveLength(1);
    expect(checkpointsIn(run.stderr)).toEqual([{ seq: 0, head: records[0]?.hash }]);
  }, 40_000);

  it('does not publish it twice when the last record already carried a checkpoint', async () => {
    const cwd = scenario('final-checkpoint-once', 'version: 1\naudit:\n  checkpoint_every: 1\n');
    const run = await runWrap({ cwd, server: ECHO, input: messages('modern'), closeStdin: true });

    expect(run.code).toBe(0);
    const records = auditOf(cwd);
    expect(checkpointsIn(run.stderr)).toEqual([{ seq: 0, head: records[0]?.hash }]);
  }, 40_000);

  it('counts on from an earlier process, so the head it publishes is the chain head of the file', async () => {
    const cwd = scenario('final-checkpoint-resumed', 'version: 1\naudit:\n  checkpoint_every: 2\n');
    await runWrap({ cwd, server: ECHO, input: messages('legacy'), closeStdin: true });
    // The file holds 1 record. This process writes the 2nd (a periodic checkpoint) and
    // the 3rd (not one): only the end of the session covers the 3rd.
    const again = `${JSON.stringify({
      jsonrpc: '2.0',
      id: 3,
      method: 'tools/call',
      params: { name: 'echo', arguments: { text: 'again' } },
    })}\n`;
    const second = await runWrap({
      cwd,
      server: ECHO,
      input: [...messages('legacy'), again],
      closeStdin: true,
    });

    expect(second.code).toBe(0);
    const records = auditOf(cwd);
    expect(records).toHaveLength(3);
    expect(checkpointsIn(second.stderr)).toEqual([
      { seq: 1, head: records[1]?.hash },
      { seq: 2, head: records[2]?.hash },
    ]);
    expect(verify(cwd).status).toBe(0);
  }, 60_000);

  it('does not publish one when the session wrote no record', async () => {
    const cwd = scenario('final-checkpoint-none');
    const run = await runWrap({
      cwd,
      server: ECHO,
      input: messages('legacy').slice(0, 2),
      closeStdin: true,
    });

    expect(run.code).toBe(0);
    expect(checkpointsIn(run.stderr)).toEqual([]);
  }, 40_000);

  it('reaches a syslog listener, which is what the published head is for', async () => {
    const listener = createSocket('udp4');
    const received = new Promise<string>((resolve) =>
      listener.once('message', (buffer) => resolve(buffer.toString('utf8'))),
    );
    await new Promise<void>((resolve) => listener.bind(0, '127.0.0.1', resolve));
    try {
      const cwd = scenario(
        'final-checkpoint-syslog',
        `version: 1\naudit:\n  checkpoint_to: syslog\n  syslog:\n    target: udp://127.0.0.1:${listener.address().port}\n`,
      );
      const run = await runWrap({ cwd, server: ECHO, input: messages('legacy'), closeStdin: true });

      expect(run.code).toBe(0);
      const datagram = await Promise.race([
        received,
        new Promise<never>((_, reject) =>
          setTimeout(() => reject(new Error('no checkpoint datagram within 5s')), 5_000),
        ),
      ]);
      const body = JSON.parse(datagram.slice(datagram.indexOf('{'))) as { head: string };
      expect(body.head).toBe(auditOf(cwd).at(-1)?.hash);
    } finally {
      listener.close();
    }
  }, 40_000);
});

describe('wrap when the operator stops it with a signal', () => {
  // The proof that a child is gone is its pid (`alive`): `pgrep` cannot read the process
  // table everywhere these tests run, and a check that passes where it cannot look proves
  // nothing.
  const settled = (cwd: string, run: Run): void => {
    expect(run.code).toBe(0);
    expect(run.signal).toBeNull();
    expect(run.childPid).toBeDefined();
    expect(alive(run.childPid as number)).toBe(false);
    // The log is free again, and what it holds is covered by a published head.
    expect(existsSync(join(cwd, '.mcpguard', 'audit-echo.jsonl.lock'))).toBe(false);
    const records = auditOf(cwd);
    expect(records).toHaveLength(1);
    expect(checkpointsIn(run.stderr)).toEqual([{ seq: 0, head: records[0]?.hash }]);
    const result = verify(cwd);
    expect(result.status).toBe(0);
    expect(result.stdout).toContain('audit chain intact');
  };

  it.each(['SIGTERM', 'SIGINT'] as const)(
    '%s: a child that ignores the end of its stdin is stopped, the lock is released, the last checkpoint is out, and the exit is 0',
    async (signal) => {
      const cwd = scenario(`signal-${signal}`);
      // stdin stays open: only the signal ends this run.
      const run = await runWrap({
        cwd,
        server: ECHO,
        input: messages('legacy'),
        closeStdin: false,
        stubborn: true,
        signal,
      });

      expect(run.elapsedMs).toBeLessThan(LEAVE_WITHIN_MS);
      expect(textOf(run.frames.find((frame) => frame.id === 2))).toBe('hello');
      expect(run.stderr).toContain('"event":"shutdown_requested"');
      settled(cwd, run);
    },
    40_000,
  );

  it('SIGTERM in the modern era ends the same way', async () => {
    const cwd = scenario('signal-modern');
    const run = await runWrap({
      cwd,
      server: ECHO,
      input: messages('modern'),
      closeStdin: false,
      stubborn: true,
      signal: 'SIGTERM',
    });

    settled(cwd, run);
  }, 40_000);

  it.each(['legacy', 'modern'] as const)(
    '%s: a call in flight when SIGTERM arrives is still answered to the client',
    async (era) => {
      const cwd = scenario(`signal-in-flight-${era}`);
      // The server answers 2 s after the call reached it; the signal comes in between.
      const run = await runWrap({
        cwd,
        server: SLOW,
        input: messages(era, 'slow', { ms: 2_000 }),
        closeStdin: false,
        stubborn: true,
        signal: 'SIGTERM',
        inFlight: true,
      });

      expect(textOf(run.frames.find((frame) => frame.id === 2))).toBe('late answer');
      expect(run.stderr).not.toContain('still unanswered');
      settled(cwd, run);
    },
    40_000,
  );

  it('a second signal does not wait out the stop sequence: the child is killed and wrap leaves at once', async () => {
    const cwd = scenario('signal-twice');
    const run = await runWrap({
      cwd,
      server: ECHO,
      input: messages('legacy'),
      closeStdin: false,
      stubborn: true,
      signal: 'SIGTERM',
      followedBy: ['SIGTERM'],
    });

    expect(run.stderr).toContain('"event":"shutdown_forced"');
    expect(run.stderr).not.toContain('the wrapped server closed its connection');
    // One signal takes the SDK's 2 s of waiting for the child to leave by itself.
    expect(run.elapsedMs).toBeLessThan(1_500);
    settled(cwd, run);
  }, 40_000);

  it('a SIGINT followed by a SIGTERM is two requests, not one', async () => {
    const cwd = scenario('signal-mixed');
    const run = await runWrap({
      cwd,
      server: ECHO,
      input: messages('legacy'),
      closeStdin: false,
      stubborn: true,
      signal: 'SIGINT',
      followedBy: ['SIGTERM'],
    });

    expect(run.stderr).toContain('"event":"shutdown_forced"');
    expect(run.elapsedMs).toBeLessThan(1_500);
    settled(cwd, run);
  }, 40_000);

  it('a third and fourth signal do not end wrap with its child still running', async () => {
    const cwd = scenario('signal-thrice');
    const run = await runWrap({
      cwd,
      server: ECHO,
      input: messages('legacy'),
      closeStdin: false,
      stubborn: true,
      signal: 'SIGINT',
      followedBy: ['SIGINT', 'SIGINT', 'SIGTERM'],
    });

    // Not `signal: SIGINT`: the process left by itself, after its child.
    expect(run.elapsedMs).toBeLessThan(1_500);
    settled(cwd, run);
  }, 40_000);

  it('a burst of signals of both kinds never finds wrap without a handler', async () => {
    const cwd = scenario('signal-burst');
    // Forty signals a millisecond or so apart, which keep coming while wrap leaves: they land
    // on a process that is mid-stop and then on one that has done everything and is on its way
    // out. The default for a signal (to end the process by that signal, not with the exit code
    // wrap returned) must not be in force at any instant of that, not while a listener is
    // being replaced and not while the process is torn down.
    const burst = Array.from(
      { length: 40 },
      (_, index): NodeJS.Signals => (index % 2 === 0 ? 'SIGINT' : 'SIGTERM'),
    );
    const run = await runWrap({
      cwd,
      server: ECHO,
      input: messages('legacy'),
      closeStdin: false,
      stubborn: true,
      signal: 'SIGINT',
      followedBy: burst,
      gapMs: 1,
    });

    settled(cwd, run);
  }, 40_000);

  it('a client that has closed its end of stdout does not turn the stop into a failure', async () => {
    const cwd = scenario('signal-stdout-gone');
    const run = await runWrap({
      cwd,
      server: ECHO,
      input: messages('legacy'),
      closeStdin: false,
      stubborn: true,
      signal: 'SIGTERM',
      followedBy: ['SIGTERM'],
      dropStdout: true,
    });

    expect(run.stderr).not.toContain('EPIPE');
    settled(cwd, run);
  }, 40_000);

  it('a client that has closed its end of stdout and then stdin leaves with exit 0', async () => {
    const cwd = scenario('eof-stdout-gone');
    const run = await runWrap({
      cwd,
      server: ECHO,
      input: messages('legacy'),
      closeStdin: false,
      dropStdout: true,
      endStdinAfter: true,
    });

    expect(run.stderr).not.toContain('EPIPE');
    expect(run.code).toBe(0);
    expect(run.signal).toBeNull();
    expect(run.childPid).toBeDefined();
    expect(alive(run.childPid as number)).toBe(false);
  }, 40_000);

  it('a second signal during a call that will not be answered kills the child and ends the wait for it', async () => {
    const cwd = scenario('signal-in-flight-forced');
    // The call would take 30 s, and the drain would wait 10 s for it.
    const run = await runWrap({
      cwd,
      server: SLOW,
      input: messages('legacy', 'slow', { ms: 30_000 }),
      closeStdin: false,
      stubborn: true,
      signal: 'SIGTERM',
      followedBy: ['SIGTERM'],
      inFlight: true,
    });

    expect(run.stderr).toContain('"event":"shutdown_forced"');
    // The child was killed by wrap itself: that is not the wrapped server going away.
    expect(run.stderr).not.toContain('the wrapped server closed its connection');
    expect(run.elapsedMs).toBeLessThan(5_000);
    expect(run.code).toBe(0);
    expect(run.signal).toBeNull();
    expect(alive(run.childPid as number)).toBe(false);
    expect(existsSync(join(cwd, '.mcpguard', 'audit-echo.jsonl.lock'))).toBe(false);
    expect(verify(cwd).status).toBe(0);
  }, 40_000);
});

describe('wrap when the wrapped server goes away on its own', () => {
  it.each(['legacy', 'modern'] as const)(
    '%s: ends the session with the runtime exit code, without waiting for stdin',
    async (era) => {
      const cwd = scenario(`upstream-gone-${era}`);
      // `crash` answers and then exits; stdin is never closed, so only the
      // child's death can end this run.
      const run = await runWrap({
        cwd,
        server: CRASH,
        input: messages(era, 'crash', {}),
        closeStdin: false,
      });

      expect(run.code).toBe(70);
      expect(textOf(run.frames.find((frame) => frame.id === 2))).toBe('going down');
      expect(run.stderr).toContain('the wrapped server closed its connection');
      expect(run.childPid).toBeDefined();
      expect(alive(run.childPid as number)).toBe(false);
      expect(verify(cwd).status).toBe(0);
    },
    40_000,
  );
});
