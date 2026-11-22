import { PassThrough } from 'node:stream';
import { fileURLToPath } from 'node:url';
import { afterEach, describe, expect, it } from 'vitest';
import type { Gates } from './bridge.js';
import { type WrapHandle, wrapStdioServer } from './stdio-wrap.js';

/**
 * How a wrap ends when its client's input does, with the stream ends in the
 * test's hands: the bounded wait for requests still owed a reply, the report
 * of the ones that never got it, and the cancellation that releases one. The
 * wrapped server is the CLI's real echo fixture, so a real child is spawned and
 * a real upstream connection is closed.
 */

const ECHO = fileURLToPath(
  new URL('../../cli/src/testing/fixtures/echo-server.mjs', import.meta.url),
);

/** Gates that forward everything, except a call, which is held and never answered. */
const holdingGates: Gates = {
  onCall: () => new Promise(() => {}),
  onList: async (_request, forward) => forward(),
  onRead: async (_request, forward) => forward(),
  onRequest: async (_request, forward) => forward(),
};

const handles: WrapHandle[] = [];
afterEach(async () => {
  await Promise.all(handles.splice(0).map((handle) => handle.close().catch(() => {})));
});

async function start(drainTimeoutMs: number) {
  const input = new PassThrough();
  const output = new PassThrough();
  const frames: Record<string, unknown>[] = [];
  let buffered = '';
  output.on('data', (chunk: Buffer) => {
    buffered += chunk.toString('utf8');
    const parts = buffered.split('\n');
    buffered = parts.pop() ?? '';
    for (const part of parts) if (part !== '') frames.push(JSON.parse(part));
  });
  const errors: Error[] = [];
  const handle = await wrapStdioServer({
    command: 'node',
    args: [ECHO],
    clientName: 'wrap-test',
    gates: holdingGates,
    input,
    output,
    drainTimeoutMs,
    onError: (error) => errors.push(error),
  });
  handles.push(handle);
  const send = (message: Record<string, unknown>) =>
    input.write(`${JSON.stringify({ jsonrpc: '2.0', ...message })}\n`);
  const reply = async (id: number) => {
    const started = Date.now();
    while (!frames.some((frame) => frame.id === id)) {
      if (Date.now() - started > 10_000) throw new Error(`no reply to ${id} within 10s`);
      await new Promise((resolve) => setTimeout(resolve, 10));
    }
  };
  return { input, handle, errors, send, reply };
}

const opening = {
  id: 1,
  method: 'initialize',
  params: {
    protocolVersion: '2025-11-25',
    capabilities: {},
    clientInfo: { name: 't', version: '0' },
  },
};
const heldCall = {
  id: 2,
  method: 'tools/call',
  params: { name: 'echo', arguments: { text: 'x' } },
};

/** Resolves with how long `promise` took, or fails if it takes longer than `limitMs`. */
async function timed(promise: Promise<unknown>, limitMs: number): Promise<number> {
  const started = Date.now();
  await Promise.race([
    promise,
    new Promise((_, reject) =>
      setTimeout(() => reject(new Error(`did not settle within ${limitMs} ms`)), limitMs),
    ),
  ]);
  return Date.now() - started;
}

describe('wrapStdioServer when its input ends', () => {
  it('stops waiting for a request that is never answered, and says so once', async () => {
    const { input, handle, errors, send, reply } = await start(300);
    send(opening);
    await reply(1);
    send({ method: 'notifications/initialized' });
    send(heldCall);
    // `end` is followed by `close` on this stream, as on a piped stdin: one ending, one report.
    input.end();

    const waited = await timed(handle.closed, 5_000);
    expect(waited).toBeGreaterThanOrEqual(250);
    expect(handle.endedBy()).toBe('client');
    await handle.close();
    expect(errors.map((error) => error.message)).toEqual([
      'closing with 1 request(s) still unanswered',
    ]);
  }, 30_000);

  it('does not wait for a request the client cancelled', async () => {
    // A timeout long enough that waiting for it would fail the limit below.
    const { input, handle, errors, send, reply } = await start(60_000);
    send(opening);
    await reply(1);
    send({ method: 'notifications/initialized' });
    send(heldCall);
    send({ method: 'notifications/cancelled', params: { requestId: 2 } });
    input.end();

    const waited = await timed(handle.closed, 5_000);
    expect(waited).toBeLessThan(5_000);
    await handle.close();
    expect(errors).toEqual([]);
  }, 30_000);

  it('ends at once when nothing is owed', async () => {
    const { input, handle, errors, send, reply } = await start(60_000);
    send(opening);
    await reply(1);
    input.end();

    await timed(handle.closed, 5_000);
    await handle.close();
    expect(handle.endedBy()).toBe('client');
    expect(errors).toEqual([]);
  }, 30_000);
});
