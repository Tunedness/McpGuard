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
import { join } from 'node:path';
import { type AuditFields, type AuditRecord, verifyChain } from '@tunedness/mcpguard-core';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { AuditWriter, readChainTail } from './audit-writer.js';
import { CliError, EXIT } from './errors.js';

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
    writeFileSync(path.replace('nested/', ''), '');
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
