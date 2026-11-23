import { type ChildProcess, spawn, spawnSync } from 'node:child_process';
import {
  appendFileSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  statSync,
  writeFileSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { Client, StreamableHTTPClientTransport } from '@modelcontextprotocol/client';
import { StdioClientTransport } from '@modelcontextprotocol/client/stdio';
import { verifyChain } from '@tunedness/mcpguard-core';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';

/**
 * ADR-004, 2026-11-22 amendment, end to end: a second `wrap` or `serve` process
 * on the same audit file continues the chain, so `audit verify` calls the file
 * intact; and a file whose last line cannot be continued stops the start, with
 * the file untouched. Real processes, the built binary.
 */

const HERE = dirname(fileURLToPath(import.meta.url));
const MAIN = join(HERE, '..', '..', 'dist', 'main.js');
const ECHO = join(HERE, '..', 'testing', 'fixtures', 'echo-server.mjs');

let root: string;
const children: ChildProcess[] = [];

beforeAll(() => {
  root = mkdtempSync(join(tmpdir(), 'mcpguard-continuity-'));
});
afterAll(() => {
  for (const child of children.splice(0)) child.kill('SIGKILL');
  rmSync(root, { recursive: true, force: true });
});

function scenario(name: string): string {
  const cwd = join(root, name);
  mkdirSync(cwd, { recursive: true });
  writeFileSync(join(cwd, 'guardpolicy.yaml'), 'version: 1\n');
  return cwd;
}

/** Where the default log lands: `wrap` per server name (`--name echo`), `serve` one. */
const auditFile = (cwd: string, mode: 'wrap' | 'serve'): string =>
  join(cwd, '.mcpguard', mode === 'wrap' ? 'audit-echo.jsonl' : 'audit.jsonl');
const linesOf = (cwd: string, mode: 'wrap' | 'serve'): string[] =>
  readFileSync(auditFile(cwd, mode), 'utf8')
    .split('\n')
    .filter((line) => line !== '');

function verify(cwd: string): { status: number | null; stdout: string; stderr: string } {
  const result = spawnSync('node', [MAIN, 'audit', 'verify'], { cwd, encoding: 'utf8' });
  return { status: result.status, stdout: result.stdout, stderr: result.stderr };
}

/** One `wrap` process: opens, makes one call, closes. */
async function wrapSession(cwd: string): Promise<void> {
  const client = new Client({ name: 'continuity', version: '0.0.0' });
  await client.connect(
    new StdioClientTransport({
      command: 'node',
      args: [MAIN, 'wrap', '--name', 'echo', '--', 'node', ECHO],
      cwd,
      stderr: 'ignore',
    }),
  );
  try {
    await client.callTool({ name: 'echo', arguments: { text: 'a clean result' } });
  } finally {
    await client.close().catch(() => {});
  }
}

/** One `serve` process: starts, makes one call over HTTP, stops. */
async function serveSession(cwd: string): Promise<void> {
  const child = spawn(
    'node',
    [MAIN, 'serve', '--name', 'echo', '--port', '0', '--', 'node', ECHO],
    {
      cwd,
      stdio: ['ignore', 'ignore', 'pipe'],
    },
  );
  children.push(child);
  const exited = new Promise<number | null>((resolve) => child.once('exit', resolve));
  const started = await new Promise<{ servers: { url: string }[] }>((resolve, reject) => {
    let seen = '';
    const timer = setTimeout(() => reject(new Error(`timed out; saw: ${seen}`)), 20_000);
    child.stderr?.on('data', (chunk: Buffer) => {
      seen += chunk.toString('utf8');
      const line = seen.split('\n').find((l) => l.includes('"serve_started"'));
      if (line !== undefined) {
        clearTimeout(timer);
        resolve(JSON.parse(line.replace('[mcpguard] ', '')));
      }
    });
    child.once('exit', (code) => {
      clearTimeout(timer);
      reject(new Error(`exited ${code}; saw: ${seen}`));
    });
  });
  const client = new Client({ name: 'continuity', version: '1.0.0' });
  try {
    await client.connect(
      new StreamableHTTPClientTransport(new URL((started.servers[0] as { url: string }).url)),
    );
    await client.callTool({ name: 'echo', arguments: { text: 'a clean result' } });
  } finally {
    await client.close().catch(() => {});
    child.kill('SIGTERM');
    await exited;
  }
}

describe.each([
  ['wrap', wrapSession],
  ['serve', serveSession],
] as const)('%s', (mode, session) => {
  it('continues the chain across processes: audit verify says intact and exits 0', async () => {
    const cwd = scenario(`${mode}-continues`);
    await session(cwd);
    const afterFirst = linesOf(cwd, mode).length;
    expect(afterFirst).toBeGreaterThan(0);
    await session(cwd);
    expect(linesOf(cwd, mode).length).toBeGreaterThan(afterFirst);

    const records = linesOf(cwd, mode).map((line) => JSON.parse(line));
    expect(records.map((r) => r.seq)).toEqual(records.map((_, i) => i));
    expect(verifyChain(records).ok).toBe(true);

    const result = verify(cwd);
    expect(result.stdout).toContain('audit chain intact');
    expect(result.status).toBe(0);
  }, 60_000);

  it('stops at start-up on a last line it cannot continue, and leaves the file as it was', async () => {
    const cwd = scenario(`${mode}-refuses`);
    await session(cwd);
    // A half-written last record: the shape a crash mid-append leaves behind.
    appendFileSync(auditFile(cwd, mode), '{"seq":99,"prevHash":"00');
    const size = statSync(auditFile(cwd, mode)).size;
    const before = readFileSync(auditFile(cwd, mode));

    const args =
      mode === 'wrap'
        ? ['wrap', '--name', 'echo', '--', 'node', ECHO]
        : ['serve', '--name', 'echo', '--port', '0', '--', 'node', ECHO];
    const result = spawnSync('node', [MAIN, ...args], {
      cwd,
      encoding: 'utf8',
      input: '',
      timeout: 20_000,
    });

    expect(result.status).toBe(5);
    expect(result.stderr).toContain('cannot be continued');
    expect(result.stderr).toContain('audit verify');
    // Nothing went to the agent's stream.
    expect(result.stdout).toBe('');
    expect(statSync(auditFile(cwd, mode)).size).toBe(size);
    expect(readFileSync(auditFile(cwd, mode)).equals(before)).toBe(true);
  }, 60_000);
});
