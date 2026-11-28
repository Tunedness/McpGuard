import { existsSync, mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { afterEach, describe, expect, it, vi } from 'vitest';
import type { Gates } from './bridge.js';
import { createBearerAuthenticator } from './http-auth.js';
import { createHttpGateway, type GatewayCallInput } from './http-gateway.js';

/**
 * `HttpGateway.kill()`: a stop that has run out of patience SIGKILLs the stdio children the
 * gateway started. It must signal the ones that are running and only those: the pid of a child
 * that has exited (and may by now belong to another process) is left alone.
 */

const UPSTREAM = join(dirname(fileURLToPath(import.meta.url)), 'testing', 'lifecycle-upstream.mjs');

const gates: Gates<GatewayCallInput> = {
  onCall: async (_request, forward) => forward(),
  onList: async (_request, forward) => forward(),
  onRead: async (_request, forward) => forward(),
  onRequest: async (_request, forward) => forward(),
};

let dir: string;
const pids: number[] = [];
afterEach(() => {
  vi.restoreAllMocks();
  for (const pid of pids.splice(0)) {
    try {
      process.kill(pid, 'SIGKILL');
    } catch {
      // Already gone.
    }
  }
  if (dir !== undefined) rmSync(dir, { recursive: true, force: true });
});

const alive = (pid: number): boolean => {
  try {
    process.kill(pid, 0);
    return true;
  } catch (error) {
    return (error as NodeJS.ErrnoException).code !== 'ESRCH';
  }
};

/**
 * The pid of the connection's child: the second one written, the first being the probe's
 * sibling. A modern connection is up before its child has run its first line, so it is waited for.
 */
async function pidIn(file: string): Promise<number> {
  for (let waited = 0; waited < 10_000; waited += 25) {
    const written = existsSync(file) ? readFileSync(file, 'utf8').trim().split('\n') : [];
    if (written.length >= 2) {
      const pid = Number(written[1]);
      pids.push(pid);
      return pid;
    }
    await new Promise((resolve) => setTimeout(resolve, 25));
  }
  throw new Error(`the child that was to write ${file} never did`);
}

/** Every pid in `file`, remembered for the cleanup. */
function allPidsIn(file: string): number[] {
  const found = existsSync(file)
    ? readFileSync(file, 'utf8')
        .split('\n')
        .filter((line) => line !== '')
        .map(Number)
    : [];
  pids.push(...found);
  return found;
}

describe('HttpGateway.kill', () => {
  it('signals the child that is still running and not the one that has exited', async () => {
    dir = mkdtempSync(join(tmpdir(), 'mcpguard-gateway-kill-'));
    const target = (name: string, mode: string) => ({
      name,
      target: {
        command: process.execPath,
        args: [UPSTREAM],
        env: { PID_FILE: join(dir, `${name}.pid`), MODE: mode },
      },
      gates,
    });
    const gateway = createHttpGateway<GatewayCallInput>({
      // `polite` leaves when its stdin ends; `stubborn` ignores that and SIGTERM.
      servers: [target('polite', 'polite'), target('stubborn', 'stubborn')],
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
    });
    const probed = await gateway.probe();
    expect(probed.map((entry) => entry.era)).toEqual(['modern', 'modern']);
    const politePid = await pidIn(join(dir, 'polite.pid'));
    const stubbornPid = await pidIn(join(dir, 'stubborn.pid'));

    const sent: [number, string | number | undefined][] = [];
    const realKill = process.kill.bind(process);
    vi.spyOn(process, 'kill').mockImplementation((pid, signal) => {
      sent.push([pid, signal]);
      return realKill(pid, signal as NodeJS.Signals);
    });

    // The stop begins: the pids are noted, then the polite child leaves on its own and the
    // stubborn one stays, so the pid of the first is stale by the time the gateway is hurried.
    const closing = gateway.close();
    // The polite child leaves on its own once its stdin ends. Its pid is gone from the process
    // table only once the runtime has reaped it, which is also when the runtime records that it
    // exited: so a pid that is gone is a process whose exit the gateway can see. The stubborn
    // child is stopped by the SDK's steps no sooner than about 4 seconds after the close began.
    const state = () =>
      JSON.stringify({
        politePid,
        stubbornPid,
        politeAlive: alive(politePid),
        stubbornAlive: alive(stubbornPid),
      });
    for (let waited = 0; alive(politePid) && waited < 20_000; waited += 10) {
      await new Promise((resolve) => setTimeout(resolve, 10));
    }
    expect(alive(politePid), state()).toBe(false);
    expect(alive(stubbornPid), state()).toBe(true);

    gateway.kill();

    const killed = sent.filter(([, signal]) => signal === 'SIGKILL').map(([pid]) => pid);
    expect(killed, `${state()} sent ${JSON.stringify(sent)}`).toContain(stubbornPid);
    expect(killed, `${state()} sent ${JSON.stringify(sent)}`).not.toContain(politePid);
    await closing;
    expect(alive(stubbornPid)).toBe(false);
  }, 30_000);

  it('does not signal a wrapper that has exited while its own child still holds the pipes', async () => {
    dir = mkdtempSync(join(tmpdir(), 'mcpguard-gateway-kill-'));
    const shells = join(dir, 'shells.pid');
    const grandchildren = join(dir, 'grandchildren.pid');
    // `sh -c` starts the server in the background, with the pipes it was given, and leaves: the
    // server is the shell's child and holds the stdio the gateway talks through, so the
    // transport stays open although the process the gateway started is gone. A shell without job
    // control gives a background command /dev/null for stdin, and dash (`sh` on Debian and
    // Ubuntu) does so even for an explicit `<&0`; bash keeps the pipe. So the pipe is saved on
    // fd 3 first and the server's stdin is made from that copy, which every `sh` honours.
    const gateway = createHttpGateway<GatewayCallInput>({
      servers: [
        {
          name: 'wrapped',
          target: {
            command: 'sh',
            args: [
              '-c',
              'exec 3<&0; echo $$ >> "$SHELL_PIDS"; "$0" "$1" <&3 3<&- &',
              process.execPath,
              UPSTREAM,
            ],
            env: { SHELL_PIDS: shells, PID_FILE: grandchildren, MODE: 'stubborn' },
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
    });
    expect((await gateway.probe()).map((entry) => entry.era)).toEqual(['modern']);
    // The probe's sibling and the connection's own: two shells, two servers.
    await pidIn(grandchildren);
    const shellPids = allPidsIn(shells);
    expect(shellPids.length).toBeGreaterThanOrEqual(2);
    for (let waited = 0; shellPids.some(alive) && waited < 10_000; waited += 25) {
      await new Promise((resolve) => setTimeout(resolve, 25));
    }
    expect(shellPids.some(alive)).toBe(false);
    allPidsIn(grandchildren);

    const sent: [number, string | number | undefined][] = [];
    const realKill = process.kill.bind(process);
    vi.spyOn(process, 'kill').mockImplementation((pid, signal) => {
      sent.push([pid, signal]);
      return realKill(pid, signal as NodeJS.Signals);
    });

    const closing = gateway.close();
    await new Promise((resolve) => setTimeout(resolve, 100));
    gateway.kill();

    const killed = sent.filter(([, signal]) => signal === 'SIGKILL').map(([pid]) => pid);
    for (const shell of shellPids) expect(killed).not.toContain(shell);
    await closing;
  }, 30_000);
});
