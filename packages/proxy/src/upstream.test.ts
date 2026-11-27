import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import type { Client } from '@modelcontextprotocol/client';
import { describe, expect, it, vi } from 'vitest';
import {
  ABANDON_WAIT_MS,
  connectUpstream,
  limitedFetch,
  SharedUpstream,
  type UpstreamChild,
  UpstreamResponseTooLarge,
} from './upstream.js';

/** A stand-in for a connected client: all `SharedUpstream` needs of it is `close` and `onclose`. */
function fakeClient(): Client & { drop(): void; closed: boolean } {
  const client = {
    closed: false,
    onclose: undefined as (() => void) | undefined,
    async close() {
      client.closed = true;
    },
    drop() {
      client.onclose?.();
    },
  };
  return client as unknown as Client & { drop(): void; closed: boolean };
}

function bodyOf(chunks: number[]): ReadableStream<Uint8Array> {
  let index = 0;
  return new ReadableStream({
    pull(controller) {
      const size = chunks[index++];
      if (size === undefined) controller.close();
      else controller.enqueue(new Uint8Array(size));
    },
  });
}

describe('limitedFetch', () => {
  const answering = (
    body: ConstructorParameters<typeof Response>[0],
    headers: Record<string, string> = {},
  ) => (async () => new Response(body, { headers })) as typeof fetch;

  it('passes a response under the limit through unchanged', async () => {
    const wrapped = limitedFetch(100, answering('hello'));
    const response = await wrapped('http://upstream/mcp', { method: 'POST' });
    expect(await response.text()).toBe('hello');
  });

  it('refuses a response that declares itself too large without reading it', async () => {
    const wrapped = limitedFetch(10, answering('x'.repeat(50), { 'content-length': '50' }));
    await expect(wrapped('http://upstream/mcp', { method: 'POST' })).rejects.toBeInstanceOf(
      UpstreamResponseTooLarge,
    );
  });

  it('errors the stream the moment a body that never declared a length outgrows the limit', async () => {
    const wrapped = limitedFetch(10, answering(bodyOf([4, 4, 4, 4])));
    const response = await wrapped('http://upstream/mcp', { method: 'POST' });
    await expect(response.arrayBuffer()).rejects.toBeInstanceOf(UpstreamResponseTooLarge);
  });

  it('leaves the open-ended GET stream alone', async () => {
    const wrapped = limitedFetch(10, answering(bodyOf([8, 8, 8])));
    const response = await wrapped('http://upstream/mcp', { method: 'GET' });
    expect((await response.arrayBuffer()).byteLength).toBe(24);
  });

  it('names the limit it enforced', () => {
    expect(new UpstreamResponseTooLarge(1024).limit).toBe(1024);
  });
});

describe('SharedUpstream', () => {
  const clock = (now: { at: number }) => () => now.at;

  it('connects once for however many requests ask at once', async () => {
    let connects = 0;
    const client = fakeClient();
    const shared = new SharedUpstream({
      clock: () => 0,
      connect: async () => {
        connects += 1;
        await new Promise((resolve) => setTimeout(resolve, 10));
        return client;
      },
    });
    const clients = await Promise.all([shared.get(), shared.get(), shared.get()]);
    expect(connects).toBe(1);
    expect(new Set(clients).size).toBe(1);
    expect(shared.current()).toBe(client);
    expect(await shared.get()).toBe(client);
    expect(connects).toBe(1);
  });

  it('remembers a failed connect and does not retry until the back-off has passed', async () => {
    const now = { at: 0 };
    let connects = 0;
    const shared = new SharedUpstream({
      clock: clock(now),
      backoffMs: 100,
      maxBackoffMs: 250,
      connect: async () => {
        connects += 1;
        throw new Error(`down ${connects}`);
      },
    });
    await expect(shared.get()).rejects.toThrow('down 1');
    // Inside the window: the same failure, no new attempt.
    now.at = 99;
    await expect(shared.get()).rejects.toThrow('down 1');
    expect(connects).toBe(1);
    // After it: one more try, and the next window is twice as long.
    now.at = 100;
    await expect(shared.get()).rejects.toThrow('down 2');
    now.at = 100 + 199;
    await expect(shared.get()).rejects.toThrow('down 2');
    now.at = 100 + 200;
    await expect(shared.get()).rejects.toThrow('down 3');
    // Capped.
    now.at = 300 + 249;
    await expect(shared.get()).rejects.toThrow('down 3');
    now.at = 300 + 250;
    await expect(shared.get()).rejects.toThrow('down 4');
    expect(connects).toBe(4);
  });

  it('reconnects after an established connection drops, and says so', async () => {
    const events: string[] = [];
    const first = fakeClient();
    const second = fakeClient();
    const queue = [first, second];
    const shared = new SharedUpstream({
      clock: () => 0,
      connect: async () => queue.shift() as Client,
      onConnected: () => events.push('connected'),
      onLost: () => events.push('lost'),
    });
    expect(await shared.get()).toBe(first);
    first.drop();
    expect(shared.current()).toBeUndefined();
    expect(await shared.get()).toBe(second);
    expect(events).toEqual(['connected', 'lost', 'connected']);
  });

  it('closes its client and refuses further use', async () => {
    const client = fakeClient();
    const shared = new SharedUpstream({ clock: () => 0, connect: async () => client });
    await shared.get();
    await shared.close();
    expect(client.closed).toBe(true);
    await expect(shared.get()).rejects.toThrow(/shutting down/);
  });

  it('closes a connection that finished connecting after it was asked to close', async () => {
    const client = fakeClient();
    let finish: () => void = () => {};
    const shared = new SharedUpstream({
      clock: () => 0,
      connect: () =>
        new Promise<Client>((resolve) => {
          finish = () => resolve(client);
        }),
    });
    const pending = shared.get();
    const settled = pending.catch((error: Error) => error.message);
    // A close waits for the opening it abandoned; this stub only ends when it is told to.
    const closing = shared.close();
    finish();
    await closing;
    expect(await settled).toMatch(/shutting down/);
    expect(client.closed).toBe(true);
  });
  it('abandons a connection that is still opening when it is closed', async () => {
    let signal: AbortSignal | undefined;
    const shared = new SharedUpstream({
      clock: () => 0,
      connect: (given) => {
        signal = given;
        return new Promise<Client>((_resolve, reject) => {
          given.addEventListener('abort', () => reject(new Error('abandoned')), { once: true });
        });
      },
    });
    const pending = shared.get();
    const settled = pending.catch((error: Error) => error.message);
    expect(signal?.aborted).toBe(false);
    await shared.close();
    expect(signal?.aborted).toBe(true);
    expect(await settled).toBe('abandoned');
  });

  it('does not wait forever for an opening that ignores the signal', async () => {
    const shared = new SharedUpstream({
      clock: () => 0,
      connect: () => new Promise<Client>(() => {}),
    });
    void shared.get().catch(() => {});
    vi.useFakeTimers();
    try {
      const closing = shared.close();
      await vi.advanceTimersByTimeAsync(ABANDON_WAIT_MS);
      await closing;
    } finally {
      vi.useRealTimers();
    }
  });
});

describe('connectUpstream', () => {
  it('starts nothing when it is already abandoned', async () => {
    const abandoned = AbortSignal.abort(new Error('stop'));
    await expect(
      connectUpstream({
        target: { command: 'definitely-not-a-command', args: [] },
        era: 'modern',
        clientName: 'test',
        signal: abandoned,
      }),
    ).rejects.toThrow('stop');
  });
});

describe('how a tracked child tells whether its process has exited', () => {
  const UPSTREAM = join(
    dirname(fileURLToPath(import.meta.url)),
    'testing',
    'lifecycle-upstream.mjs',
  );

  /** Connects a real stdio upstream and hands back what `track` was given, with a way to dress the SDK's process handle. */
  async function tracked() {
    const dir = mkdtempSync(join(tmpdir(), 'mcpguard-tracked-'));
    let child: UpstreamChild | undefined;
    const client = await connectUpstream({
      target: {
        command: process.execPath,
        args: [UPSTREAM],
        env: { PID_FILE: join(dir, 'pids') },
      },
      era: 'modern',
      clientName: 'test',
      track: (given) => {
        child = given;
      },
    });
    const transport = client.transport as unknown as { _process?: unknown };
    const real = Object.getOwnPropertyDescriptor(transport, '_process');
    const pid = (transport as { pid: number }).pid;
    return {
      child: child as UpstreamChild,
      pid,
      /** Makes the transport's `_process` read as `shape` until `done`. */
      dress: (shape: PropertyDescriptor) => Object.defineProperty(transport, '_process', shape),
      async done() {
        if (real !== undefined) Object.defineProperty(transport, '_process', real);
        await client.close();
        rmSync(dir, { recursive: true, force: true });
      },
    };
  }

  it('says running for a live child, and exited for one the runtime reports as ended', async () => {
    const t = await tracked();
    try {
      expect(t.child.snapshot()?.exited()).toBe(false);
      t.dress({ value: { pid: t.pid, exitCode: 0, signalCode: null }, configurable: true });
      expect(t.child.snapshot()?.exited()).toBe(true);
      t.dress({ value: { pid: t.pid, exitCode: null, signalCode: 'SIGKILL' }, configurable: true });
      expect(t.child.snapshot()?.exited()).toBe(true);
    } finally {
      await t.done();
    }
  });

  it.each([
    ['undefined fields', { pid: 0, exitCode: undefined, signalCode: undefined }],
    ['fields of another type', { pid: 0, exitCode: '0', signalCode: 7 }],
    ['no exit fields at all', { pid: 0 }],
  ])('takes a handle with %s as running, so the child is signalled', async (_label, shape) => {
    const t = await tracked();
    try {
      t.dress({ value: { ...shape, pid: t.pid }, configurable: true });
      const noted = t.child.snapshot();
      expect(noted?.pid).toBe(t.pid);
      expect(noted?.exited()).toBe(false);
    } finally {
      await t.done();
    }
  });

  it('does not throw when reading the handle does, and takes the child as running', async () => {
    const t = await tracked();
    try {
      // The pid is read from the handle too, so it is given once and the reads after it fail.
      let reads = 0;
      const handle = {
        pid: t.pid,
        get exitCode(): number | null {
          reads += 1;
          throw new Error('unreadable');
        },
        signalCode: null,
      };
      t.dress({ value: handle, configurable: true });
      const noted = t.child.snapshot();
      expect(noted?.pid).toBe(t.pid);
      expect(noted?.exited()).toBe(false);
      expect(reads).toBeGreaterThan(0);
    } finally {
      await t.done();
    }
  });
});
