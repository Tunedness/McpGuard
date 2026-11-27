import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { networkInterfaces, tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { run } from '../cli.js';
import { EXIT } from '../errors.js';
import { type CliContext, StringWriter } from '../io.js';
import {
  DEFAULT_HOST,
  DEFAULT_PORT,
  isLoopbackHost,
  SHUTDOWN_DEADLINE_MS,
  stopRequest,
} from './serve.js';

/**
 * `serve`, in this process: what it refuses to start on, and what it binds when
 * it does. The refusals are the point — a gateway that starts is reachable, so a
 * configuration that would leave it open has to stop before it listens.
 */

const HERE = dirname(fileURLToPath(import.meta.url));
const ECHO = join(HERE, '..', 'testing', 'fixtures', 'echo-server.mjs');

let dir: string;
beforeEach(() => {
  dir = mkdtempSync(join(tmpdir(), 'mcpguard-serve-'));
});
afterEach(() => {
  rmSync(dir, { recursive: true, force: true });
});

function context(argv: string[], policy?: string) {
  if (policy !== undefined) {
    mkdirSync(dir, { recursive: true });
    writeFileSync(join(dir, 'guardpolicy.yaml'), policy);
  }
  const stdout = new StringWriter();
  const stderr = new StringWriter();
  let stop: () => void = () => {};
  const ctx: CliContext = {
    argv: ['serve', ...argv],
    stdout,
    stderr,
    env: { PATH: process.env.PATH },
    cwd: dir,
    onShutdown: (listener) => {
      stop = listener;
    },
  };
  return { ctx, stdout, stderr, stop: () => stop() };
}

const SHA = 'a'.repeat(64);

describe('isLoopbackHost', () => {
  it.each(['127.0.0.1', '127.1.2.3', 'localhost', '::1', '[::1]'])('%s is loopback', (host) => {
    expect(isLoopbackHost(host)).toBe(true);
  });

  it.each(['0.0.0.0', '::', '192.168.1.5', 'gateway.internal', '10.0.0.1', '127.0.0'])(
    '%s is not',
    (host) => {
      expect(isLoopbackHost(host)).toBe(false);
    },
  );
});

describe('what serve refuses to start on', () => {
  it('prints its help', async () => {
    const { ctx, stdout } = context(['--help']);
    expect(await run(ctx)).toBe(EXIT.ok);
    expect(stdout.text).toContain('--upstream <url>');
    expect(stdout.text).toContain(String(DEFAULT_PORT));
  });

  it.each([
    ['no upstream at all', [], 'serve needs an upstream'],
    ['a flag it does not know', ['--prot', '9', '--upstream', 'http://x.example/mcp'], '"--prot"'],
    [
      'both an upstream URL and a command',
      ['--upstream', 'http://x.example/mcp', '--', 'node', ECHO],
      'not both',
    ],
    ['an upstream that is not a URL', ['--upstream', 'not a url'], 'not a URL'],
    ['an upstream that is not http', ['--upstream', 'ftp://x.example/mcp'], 'http: or https:'],
    ['an upstream flag with no value', ['--upstream'], '--upstream needs a'],
    ['a port that is not a number', ['--port', 'eighty', '--', 'node', ECHO], 'not a port number'],
    ['a port out of range', ['--port', '70000', '--', 'node', ECHO], 'not a port number'],
    ['a name that cannot be a path segment', ['--name', 'a/b', '--', 'node', ECHO], 'URL path'],
  ])('%s', async (_label, argv, message) => {
    const { ctx, stderr } = context(argv);
    expect(await run(ctx)).toBe(EXIT.usage);
    expect(stderr.text).toContain(message);
  });

  it('a command that is not there is a runtime failure, as it is for wrap (ADR-011, 2026-11-24 amendment)', async () => {
    const served = context(['--', 'no-such-command-anywhere']);
    expect(await run(served.ctx)).toBe(EXIT.runtime);
    expect(served.stderr.text).toContain('"no-such-command-anywhere" was not found');
    expect(served.stderr.text).not.toContain('serve_started');

    const wrapped = context([]);
    const wrapContext = {
      ...wrapped.ctx,
      argv: ['wrap', '--name', 'x', '--', 'no-such-command-anywhere'],
    };
    expect(await run(wrapContext)).toBe(EXIT.runtime);
    expect(wrapped.stderr.text).toContain('"no-such-command-anywhere" was not found');
  });

  it('a bind that is reachable from the network, without a token and the hostnames it answers to', async () => {
    const { ctx, stderr } = context(['--host', '0.0.0.0', '--port', '0', '--', 'node', ECHO]);
    expect(await run(ctx)).toBe(EXIT.policy);
    expect(stderr.text).toContain('refusing to bind 0.0.0.0');
    expect(stderr.text).toContain('auth.tokens and http.allowed_hosts');
    // And nothing started: no start-up line.
    expect(stderr.text).not.toContain('serve_started');
  });

  it('a network bind with a token but no hostnames, naming only what is missing', async () => {
    const { ctx, stderr } = context(
      ['--host', '0.0.0.0', '--port', '0', '--', 'node', ECHO],
      `version: 1\nauth:\n  tokens:\n    - { identity: alice, token_sha256: "${SHA}" }\n`,
    );
    expect(await run(ctx)).toBe(EXIT.policy);
    expect(stderr.text).toContain('does not set http.allowed_hosts');
    expect(stderr.text).not.toContain('auth.tokens');
  });

  it('a network bind with hostnames but no token', async () => {
    const { ctx, stderr } = context(
      ['--host', '0.0.0.0', '--port', '0', '--', 'node', ECHO],
      'version: 1\nhttp:\n  allowed_hosts: [gw.example.com]\n',
    );
    expect(await run(ctx)).toBe(EXIT.policy);
    expect(stderr.text).toContain('does not set auth.tokens');
  });

  it('a name given an upstream both on the command line and in the policy', async () => {
    const { ctx, stderr } = context(
      ['--name', 'echo', '--port', '0', '--', 'node', ECHO],
      'version: 1\nservers:\n  echo:\n    upstream: { url: "http://other.example/mcp" }\n',
    );
    expect(await run(ctx)).toBe(EXIT.policy);
    expect(stderr.text).toContain('both here and in the policy');
  });

  it('a --name with nothing to name: the servers of a policy are named by their keys', async () => {
    const { ctx, stderr } = context(
      ['--name', 'echo'],
      `version: 1\nservers:\n  alpha:\n    upstream: { command: node, args: ["${ECHO}"] }\n`,
    );
    expect(await run(ctx)).toBe(EXIT.usage);
    expect(stderr.text).toContain('--name names the server of --upstream');
  });

  it.each([
    ['a name that cannot be a path segment', 'a/b', '{ url: "http://x.example/mcp" }', 'URL path'],
    ['a command that is not there', 'alpha', '{ command: no-such-command-anywhere }', 'not found'],
  ])('a server in the policy with %s', async (_label, name, upstream, message) => {
    const { ctx, stderr } = context(
      ['--port', '0'],
      `version: 1\nservers:\n  "${name}":\n    upstream: ${upstream}\n`,
    );
    expect(await run(ctx)).toBe(EXIT.policy);
    expect(stderr.text).toContain(message);
    expect(stderr.text).not.toContain('serve_started');
  });

  it('a policy whose servers define no upstream, with none given here', async () => {
    const { ctx, stderr } = context(
      ['--port', '0'],
      'version: 1\nservers:\n  alpha:\n    roles: [reader]\n',
    );
    expect(await run(ctx)).toBe(EXIT.usage);
    expect(stderr.text).toContain('servers.<name>.upstream in the policy');
  });

  it('a session.key the ladder does not implement', async () => {
    const { ctx, stderr } = context(
      ['--port', '0', '--', 'node', ECHO],
      'version: 1\nsession:\n  key: cookie\n',
    );
    expect(await run(ctx)).toBe(EXIT.policy);
    expect(stderr.text).toContain('session.key "cookie" is not supported');
  });

  it('a port that is already taken, as a runtime failure and not a crash', async () => {
    const first = context(['--port', '0', '--', 'node', ECHO]);
    const running = run(first.ctx);
    const started = await startedLine(first.stderr);
    // The first holds the default audit log; the second is here for the port, not the log.
    const second = context(
      ['--port', String(started.port), '--', 'node', ECHO],
      'version: 1\naudit:\n  enabled: false\n',
    );
    expect(await run(second.ctx)).toBe(EXIT.runtime);
    expect(second.stderr.text).toContain('failed to bind');
    first.stop();
    expect(await running).toBe(EXIT.ok);
  });
});

/** Waits for the start-up line and parses it. */
async function startedLine(
  stderr: StringWriter,
): Promise<Record<string, unknown> & { port: number }> {
  for (let attempt = 0; attempt < 200; attempt++) {
    const line = stderr.lines.find((entry) => entry.includes('"serve_started"'));
    if (line !== undefined) return JSON.parse(line.replace('[mcpguard] ', ''));
    await new Promise((resolve) => setTimeout(resolve, 50));
  }
  throw new Error(`serve did not start: ${stderr.text}`);
}

describe('what serve binds when it does start', () => {
  it('loopback only, by default: reachable there and refused everywhere else', async () => {
    const { ctx, stderr, stop } = context(['--name', 'echo', '--port', '0', '--', 'node', ECHO]);
    const running = run(ctx);
    const started = await startedLine(stderr);

    expect(DEFAULT_HOST).toBe('127.0.0.1');
    expect(started.host).toBe('127.0.0.1');
    expect(started.transport).toBe('plain-http');
    expect(started.auth).toBe('none');
    expect(started.servers).toEqual([
      expect.objectContaining({
        name: 'echo',
        url: `http://127.0.0.1:${started.port}/mcp/echo`,
        upstream: 'stdio',
        defined: 'command line',
      }),
    ]);
    expect(started).not.toHaveProperty('warning');
    const health = await fetch(`http://127.0.0.1:${started.port}/healthz`);
    expect(health.status).toBe(200);

    // The machine's other addresses: a loopback-only listener does not answer on them.
    const others = Object.values(networkInterfaces())
      .flat()
      .filter((entry) => entry !== undefined && !entry.internal && entry.family === 'IPv4');
    for (const entry of others.slice(0, 2)) {
      const refused = await fetch(`http://${entry?.address}:${started.port}/healthz`, {
        signal: AbortSignal.timeout(2_000),
      }).then(
        () => false,
        () => true,
      );
      expect(refused, `${entry?.address} must not answer`).toBe(true);
    }

    stop();
    expect(await running).toBe(EXIT.ok);
    expect(stderr.text).toContain('serve_stopped');
  }, 30_000);

  it('a network bind, once it has what it needs, and says plainly that it is plain HTTP', async () => {
    const { ctx, stderr, stop } = context(
      ['--name', 'echo', '--host', '0.0.0.0', '--port', '0', '--', 'node', ECHO],
      `version: 1\nauth:\n  tokens:\n    - { identity: alice, token_sha256: "${SHA}" }\nhttp:\n  allowed_hosts: [gw.example.com]\n`,
    );
    const running = run(ctx);
    const started = await startedLine(stderr);
    expect(started.auth).toBe('token');
    expect(String(started.warning)).toContain('plain HTTP');
    // The token is a hash in the policy and appears nowhere in what serve says.
    expect(stderr.text).not.toContain('token_sha256');
    stop();
    expect(await running).toBe(EXIT.ok);
  }, 30_000);
});

describe('serving several servers', () => {
  const two = (extra = ''): string =>
    [
      'version: 1',
      'servers:',
      '  alpha:',
      `    upstream: { command: node, args: ["${ECHO}"] }`,
      '  beta:',
      `    upstream: { command: node, args: ["${ECHO}"] }`,
      extra,
    ].join('\n');

  it('starts one endpoint for each server the policy defines, and says where each is', async () => {
    const { ctx, stderr, stop } = context(['--port', '0'], two());
    const running = run(ctx);
    const started = await startedLine(stderr);

    expect(started.servers).toEqual([
      expect.objectContaining({
        name: 'alpha',
        url: `http://127.0.0.1:${started.port}/mcp/alpha`,
        upstream: 'stdio',
        defined: 'policy',
      }),
      expect.objectContaining({
        name: 'beta',
        url: `http://127.0.0.1:${started.port}/mcp/beta`,
        upstream: 'stdio',
        defined: 'policy',
      }),
    ]);
    const unknown = await fetch(`http://127.0.0.1:${started.port}/mcp/gamma`, { method: 'POST' });
    expect(unknown.status).toBe(404);
    stop();
    expect(await running).toBe(EXIT.ok);
    expect(stderr.text).toContain('"servers":["alpha","beta"]');
  }, 30_000);

  it('adds the server given here to the ones in the policy', async () => {
    const { ctx, stderr, stop } = context(
      ['--name', 'extra', '--port', '0', '--', 'node', ECHO],
      two(),
    );
    const running = run(ctx);
    const started = await startedLine(stderr);
    expect(
      (started.servers as { name: string; defined: string }[]).map((s) => [s.name, s.defined]),
    ).toEqual([
      ['extra', 'command line'],
      ['alpha', 'policy'],
      ['beta', 'policy'],
    ]);
    stop();
    expect(await running).toBe(EXIT.ok);
  }, 30_000);

  it('starts although one upstream is down, and says which', async () => {
    const { ctx, stderr, stop } = context(
      ['--port', '0'],
      [
        'version: 1',
        'servers:',
        '  alpha:',
        `    upstream: { command: node, args: ["${ECHO}"] }`,
        '  gone:',
        '    upstream: { url: "http://127.0.0.1:9/mcp" }',
      ].join('\n'),
    );
    const running = run(ctx);
    const started = await startedLine(stderr);
    const servers = started.servers as { name: string; upstreamEra: string }[];
    expect(servers.find((s) => s.name === 'alpha')?.upstreamEra).toBe('modern');
    expect(servers.find((s) => s.name === 'gone')?.upstreamEra).toBe('unavailable');
    stop();
    expect(await running).toBe(EXIT.ok);
  }, 30_000);
});

describe('stopRequest (the stop is bounded: ADR-004, 2026-11-24 amendment)', () => {
  /** A context that remembers every listener, as a process remembers its signal listeners. */
  function armed() {
    const listeners: (() => void)[] = [];
    const ctx = {
      onShutdown: (listener: () => void) => listeners.push(listener),
    } as unknown as CliContext;
    /** One signal: it reaches every listener that is armed, and each is spent once called. */
    const signal = (): void => {
      for (const listener of listeners.splice(0)) listener();
    };
    return { ctx, listeners, signal };
  }
  const settled = async (promise: Promise<void>): Promise<boolean> => {
    let done = false;
    void promise.then(() => {
      done = true;
    });
    for (let tick = 0; tick < 5; tick++) await Promise.resolve();
    return done;
  };

  afterEach(() => {
    vi.useRealTimers();
  });

  it('settles hurry on the second request, and not on the first', async () => {
    const { ctx, signal } = armed();
    const stop = stopRequest(ctx);
    expect(stop.requested()).toBe(false);
    signal();
    expect(stop.requested()).toBe(true);
    await stop.signalled;
    expect(await settled(stop.hurry)).toBe(false);
    await new Promise((resolve) => setImmediate(resolve));
    signal();
    expect(await settled(stop.hurry)).toBe(true);
    stop.done();
  });

  it('settles hurry when the deadline has passed since the first request', async () => {
    vi.useFakeTimers();
    const { ctx, signal } = armed();
    const stop = stopRequest(ctx);
    signal();
    await vi.advanceTimersByTimeAsync(SHUTDOWN_DEADLINE_MS - 1);
    expect(await settled(stop.hurry)).toBe(false);
    await vi.advanceTimersByTimeAsync(1);
    expect(await settled(stop.hurry)).toBe(true);
  });

  it('does not run the deadline once the stop is over', async () => {
    vi.useFakeTimers();
    const { ctx, signal } = armed();
    const stop = stopRequest(ctx);
    signal();
    stop.done();
    await vi.advanceTimersByTimeAsync(SHUTDOWN_DEADLINE_MS * 2);
    expect(await settled(stop.hurry)).toBe(false);
  });

  it('counts the listeners one signal reaches as one request, and re-arms only once for them', async () => {
    const { ctx, listeners } = armed();
    const stop = stopRequest(ctx);
    // The listener sits on SIGINT and SIGTERM alike: both calls belong to one request.
    const [first] = listeners;
    expect(listeners.length).toBe(1);
    (first as () => void)();
    (first as () => void)();
    expect(listeners.length).toBe(2);
    expect(await settled(stop.hurry)).toBe(false);
    stop.done();
  });

  it('does not let the listeners multiply when the signals alternate', async () => {
    const { ctx, listeners, signal } = armed();
    const stop = stopRequest(ctx);
    for (let i = 0; i < 40; i++) {
      await new Promise((resolve) => setImmediate(resolve));
      signal();
    }
    // One signal spends them all and each request arms one: the count stays where it began.
    expect(listeners.length).toBeLessThanOrEqual(2);
    stop.done();
  });
});
