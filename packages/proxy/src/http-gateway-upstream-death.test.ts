import { existsSync, mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { afterEach, describe, expect, it } from 'vitest';
import type { Gates } from './bridge.js';
import { createBearerAuthenticator } from './http-auth.js';
import { createHttpGateway, type GatewayCallInput } from './http-gateway.js';
import { startHttpEndpoint } from './node-http.js';

/**
 * A legacy session whose stdio upstream dies (ADR-011). The call in flight has to be answered
 * with an error, which means the session's transport must outlive the upstream by exactly as
 * long as it takes to write that answer: no shorter (the client would be left with an empty
 * stream), and no longer than the answers it owes are out, or a bound, or a client that
 * deletes the session (a live upstream is not left running for it).
 *
 * The session's transport is observed through its standalone `GET` stream, which ends when,
 * and only when, the transport is closed. The gate holds the call after the upstream's failure
 * so a test decides when the answer can be written.
 */

const STDIO_UPSTREAM = join(
  dirname(fileURLToPath(import.meta.url)),
  'testing',
  'stdio-upstream.mjs',
);
const BASE_HEADERS = {
  'content-type': 'application/json',
  accept: 'application/json, text/event-stream',
};

interface Rig {
  readonly url: string;
  readonly marker: string;
  /** Lets the gate pass the upstream's failure on to the transport. */
  readonly letAnswer: () => void;
}

let dir: string;
const cleanups: (() => Promise<unknown>)[] = [];
afterEach(async () => {
  await Promise.allSettled(
    cleanups
      .splice(0)
      .reverse()
      .map((close) => close()),
  );
  if (dir !== undefined) rmSync(dir, { recursive: true, force: true });
});

async function rig(options: { answerGraceMs?: number } = {}): Promise<Rig> {
  dir = mkdtempSync(join(tmpdir(), 'mcpguard-upstream-death-'));
  const marker = join(dir, 'slow.started');
  let letAnswer: () => void = () => {};
  const answerAllowed = new Promise<void>((resolve) => {
    letAnswer = resolve;
  });
  const gates: Gates<GatewayCallInput> = {
    // The failure of the upstream is held here until the test says the answer may go out.
    onCall: async (_request, forward) => {
      try {
        return await forward();
      } finally {
        await answerAllowed;
      }
    },
    onList: async (_request, forward) => forward(),
    onRead: async (_request, forward) => forward(),
    onRequest: async (_request, forward) => forward(),
  };
  const gateway = createHttpGateway<GatewayCallInput>({
    servers: [
      {
        name: 'up',
        target: {
          command: process.execPath,
          args: [STDIO_UPSTREAM],
          env: { SLOW_MARKER: marker },
        },
        gates,
      },
    ],
    callContext: (input) => input,
    sessionOf: (call) => call.session.sessionId,
    auth: createBearerAuthenticator([]),
    allowedHosts: [],
    allowedOrigins: [],
    session: { key: 'auto', idleTimeoutMs: 600_000, maxBindings: 64 },
    maxUpstreamConnections: 8,
    maxBodyBytes: 1_000_000,
    maxUpstreamResponseBytes: 1_000_000,
    clientName: 'mcpguard-test',
    version: '9.9.9',
    onError: () => {},
    ...(options.answerGraceMs !== undefined ? { answerGraceMs: options.answerGraceMs } : {}),
  });
  cleanups.push(() => gateway.close());
  const endpoint = await startHttpEndpoint({ handler: gateway.fetch, host: '127.0.0.1', port: 0 });
  cleanups.push(() => endpoint.close());
  return { url: `http://127.0.0.1:${endpoint.port}/mcp/up`, marker, letAnswer };
}

/** A legacy session opened by hand, with its standalone stream open. */
async function openSession(r: Rig): Promise<{
  id: string;
  /** Whether the standalone stream is over within `ms`: it is, when the session's transport closes. */
  standaloneEndsWithin(ms: number): Promise<boolean>;
}> {
  const opened = await fetch(r.url, {
    method: 'POST',
    headers: BASE_HEADERS,
    body: JSON.stringify({
      jsonrpc: '2.0',
      id: 1,
      method: 'initialize',
      params: {
        protocolVersion: '2025-11-25',
        capabilities: {},
        clientInfo: { name: 'death-test', version: '1.0.0' },
      },
    }),
  });
  await opened.text();
  const id = opened.headers.get('mcp-session-id') as string;
  const headers = { ...BASE_HEADERS, 'mcp-session-id': id, 'mcp-protocol-version': '2025-11-25' };
  const notified = await fetch(r.url, {
    method: 'POST',
    headers,
    body: JSON.stringify({ jsonrpc: '2.0', method: 'notifications/initialized' }),
  });
  await notified.text();
  // Its headers go out with its first event, so it is not awaited here.
  const abort = new AbortController();
  const stream = fetch(r.url, {
    headers: { ...headers, accept: 'text/event-stream' },
    signal: abort.signal,
  });
  stream.catch(() => {});
  // An open stream holds the endpoint's close: let go of it when the test is over.
  cleanups.push(async () => abort.abort());
  const over = stream.then(async (response) => {
    await response.text();
    return true;
  });
  over.catch(() => {});
  return {
    id,
    standaloneEndsWithin: async (ms) => {
      let timer: ReturnType<typeof setTimeout> | undefined;
      const expired = new Promise<boolean>((resolve) => {
        timer = setTimeout(() => resolve(false), ms);
      });
      try {
        return await Promise.race([over.catch(() => true), expired]);
      } finally {
        clearTimeout(timer);
      }
    },
  };
}

/**
 * Starts the call that parks in the upstream and resolves once it is there, with the response
 * (still to come: its headers go out with its first event) and a way to give up on it.
 */
async function startSlowCall(
  r: Rig,
  id: string,
): Promise<{ response: Promise<Response>; abandon: () => void }> {
  const abort = new AbortController();
  const response = fetch(r.url, {
    signal: abort.signal,
    method: 'POST',
    headers: {
      ...BASE_HEADERS,
      'mcp-session-id': id,
      'mcp-protocol-version': '2025-11-25',
    },
    body: JSON.stringify({
      jsonrpc: '2.0',
      id: 2,
      method: 'tools/call',
      params: { name: 'slow', arguments: {} },
    }),
  });
  for (let waited = 0; !existsSync(r.marker) && waited < 15_000; waited += 25) {
    await new Promise((resolve) => setTimeout(resolve, 25));
  }
  expect(existsSync(r.marker)).toBe(true);
  response.catch(() => {});
  cleanups.push(async () => abort.abort());
  return { response, abandon: () => abort.abort() };
}

const killUpstream = (r: Rig): void => {
  process.kill(Number(readFileSync(r.marker, 'utf8')), 'SIGKILL');
};

describe('a legacy session whose upstream dies with a call in flight', () => {
  it('writes the call its error, in the response the client is already reading', async () => {
    const r = await rig();
    const { id } = await openSession(r);
    const call = await startSlowCall(r, id);
    killUpstream(r);
    r.letAnswer();

    const answer = await (await call.response).text();
    expect(answer).toContain('"error"');
    expect(answer).toContain('"id":2');
  }, 30_000);

  it('closes the transport soon after the answers are out', async () => {
    const r = await rig();
    const { id, standaloneEndsWithin } = await openSession(r);
    const call = await startSlowCall(r, id);
    killUpstream(r);
    // The call is still owed its answer, so the transport stays: the stream is not over.
    expect(await standaloneEndsWithin(400)).toBe(false);
    r.letAnswer();
    expect(await (await call.response).text()).toContain('"error"');
    // Well inside the grace period: it is the answer that ended the wait, not the bound.
    expect(await standaloneEndsWithin(2_000)).toBe(true);
  }, 30_000);

  it('closes the transport at the bound when the answer is never written', async () => {
    const r = await rig({ answerGraceMs: 600 });
    const { id, standaloneEndsWithin } = await openSession(r);
    await startSlowCall(r, id);
    killUpstream(r);
    // The gate never lets the answer go: only the bound can end it, and not before it is up.
    expect(await standaloneEndsWithin(300)).toBe(false);
    expect(await standaloneEndsWithin(3_000)).toBe(true);
  }, 30_000);

  it('stops the upstream it holds when the client deletes the session with a call in flight', async () => {
    const r = await rig({ answerGraceMs: 30_000 });
    const { id } = await openSession(r);
    await startSlowCall(r, id);
    const pid = Number(readFileSync(r.marker, 'utf8'));

    const deleted = await fetch(r.url, {
      method: 'DELETE',
      headers: { 'mcp-session-id': id, 'mcp-protocol-version': '2025-11-25' },
    });
    expect(deleted.status).toBe(200);
    // The session is the upstream's only client: closing it stops the process, well before the
    // grace period (a delete ends the streams of the calls it cuts off, so nothing is owed).
    const alive = (): boolean => {
      try {
        process.kill(pid, 0);
        return true;
      } catch {
        return false;
      }
    };
    for (let waited = 0; alive() && waited < 8_000; waited += 100) {
      await new Promise((resolve) => setTimeout(resolve, 100));
    }
    expect(alive()).toBe(false);
  }, 30_000);
});
