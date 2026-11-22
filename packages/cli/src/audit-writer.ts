/**
 * The append-only JSONL audit writer, and the checkpoint publisher.
 *
 * This is the file side of ADR-004: it owns the hash chain (the running head and
 * the sequence), builds each record chained to the last, appends it, and
 * periodically publishes the head as a checkpoint so a wholesale file swap is
 * caught. The checkpoint never goes to stdout — in wrap mode that is the agent's
 * JSON-RPC stream — so it goes to stderr or syslog.
 *
 * The chain outlives the process (ADR-004, 2026-11-22 amendment): a writer opened
 * on a log that already has records continues from the last one, which
 * {@link readChainTail} finds and checks. Starting from genesis again would make
 * `audit verify` read an honest second session as tampering.
 */
import { appendFileSync, closeSync, fstatSync, mkdirSync, openSync, readSync } from 'node:fs';
import { dirname } from 'node:path';
import {
  type AuditFields,
  type AuditRecord,
  buildRecord,
  GENESIS_HASH,
  recordHashHolds,
  serializeRecord,
} from '@tunedness/mcpguard-core';
import { CliError, EXIT, messageOf } from './errors.js';
import type { AuditRecorder } from './runtime.js';

/** Where a checkpoint is published. */
export interface CheckpointSink {
  write(chunk: string): unknown;
}

/** How the writer is configured. */
export interface AuditWriterOptions {
  readonly path: string;
  readonly auditKey: string | undefined;
  readonly checkpointEvery: number;
  readonly checkpoint: CheckpointSink | undefined;
  /** Injected so tests can avoid the real filesystem. */
  readonly append?: (path: string, line: string) => void;
  /** The chain head to continue from, when re-opening an existing log. */
  readonly resumeFrom?: { seq: number; head: string } | undefined;
}

/** Where a chain stands: the last record's sequence number and hash. */
export interface ChainTail {
  readonly seq: number;
  readonly head: string;
}

/**
 * The longest last line {@link readChainTail} will look at. A record is a few
 * kilobytes (the masked content is capped at 4 KiB); a "line" this long is not
 * one, and reading it all to find out would make a corrupt file slow to refuse.
 */
const MAX_TAIL_LINE_BYTES = 4 * 1024 * 1024;
const TAIL_CHUNK_BYTES = 64 * 1024;
const NEWLINE = 0x0a;

/**
 * Reads the last record of an existing audit log, so a new writer can continue
 * its chain.
 *
 * Returns `undefined` when there is nothing to continue from — no file, or an
 * empty one — and the writer starts at genesis. Anything else must be a complete
 * last line that parses as a record whose own hash recomputes; otherwise this
 * throws and the process does not start. Falling back to genesis would bury a
 * tampered or truncated chain under new records, which erases the evidence.
 *
 * It reads from the end of the file in chunks, so the cost is the size of the
 * last line, not of the log.
 */
export function readChainTail(path: string): ChainTail | undefined {
  let fd: number;
  try {
    fd = openSync(path, 'r');
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code === 'ENOENT') return undefined;
    throw unreadableLog(path, error);
  }
  try {
    const size = fstatSync(fd).size;
    if (size === 0) return undefined;

    const last = Buffer.alloc(1);
    readSync(fd, last, 0, 1, size - 1);
    if (last[0] !== NEWLINE) throw unusableLog(path, 'the last line is not complete');

    // The last line is what lies between the newline before it and the final one.
    const end = size - 1;
    const parts: Buffer[] = [];
    let readFrom = end;
    let lineStart = 0;
    while (readFrom > 0) {
      if (end - readFrom > MAX_TAIL_LINE_BYTES)
        throw unusableLog(path, 'the last line is too long');
      const length = Math.min(TAIL_CHUNK_BYTES, readFrom);
      const chunk = Buffer.alloc(length);
      readSync(fd, chunk, 0, length, readFrom - length);
      const newline = chunk.lastIndexOf(NEWLINE);
      if (newline >= 0) {
        parts.unshift(chunk.subarray(newline + 1));
        lineStart = readFrom - length + newline + 1;
        break;
      }
      parts.unshift(chunk);
      readFrom -= length;
    }
    if (end - lineStart > MAX_TAIL_LINE_BYTES) throw unusableLog(path, 'the last line is too long');
    if (end === lineStart) throw unusableLog(path, 'the last line is empty');

    let record: unknown;
    try {
      record = JSON.parse(Buffer.concat(parts).toString('utf8'));
    } catch {
      throw unusableLog(path, 'the last line is not valid JSON');
    }
    if (
      typeof record !== 'object' ||
      record === null ||
      Array.isArray(record) ||
      !Number.isSafeInteger((record as AuditRecord).seq) ||
      (record as AuditRecord).seq < 0 ||
      !/^[0-9a-f]{64}$/.test(String((record as AuditRecord).hash))
    ) {
      throw unusableLog(path, 'the last line is not an audit record');
    }
    if (!recordHashHolds(record as AuditRecord)) {
      throw unusableLog(path, 'the last record does not match its own hash');
    }
    return { seq: (record as AuditRecord).seq, head: (record as AuditRecord).hash };
  } catch (error) {
    // `open` can succeed on a path that cannot be read (a directory: EISDIR on the
    // first read; a failing disk: EIO), so every read failure is the operator's to fix.
    if (error instanceof CliError) throw error;
    throw unreadableLog(path, error);
  } finally {
    closeSync(fd);
  }
}

function unreadableLog(path: string, cause: unknown): CliError {
  return new CliError(`cannot read the audit log ${path}: ${messageOf(cause)}`, {
    exitCode: EXIT.runtime,
    hints: [
      'fix the file permissions, or point `audit.path` at a file this user can read and write',
    ],
    cause,
  });
}

function unusableLog(path: string, reason: string): CliError {
  return new CliError(`the audit log ${path} cannot be continued: ${reason}`, {
    exitCode: EXIT.integrity,
    hints: [
      `inspect it with \`mcpguard audit verify ${path}\``,
      'then move or archive the file; the next start opens a new log and a new chain',
      'the file was left as it was',
    ],
  });
}

/** A JSONL audit writer that chains and checkpoints. */
export class AuditWriter implements AuditRecorder {
  readonly #options: AuditWriterOptions;
  readonly #append: (path: string, line: string) => void;
  #seq: number;
  #head: string;

  constructor(options: AuditWriterOptions) {
    this.#options = options;
    this.#append =
      options.append ??
      ((path, line) => {
        // Create the log's directory on first write rather than requiring the
        // operator to have made `.mcpguard/` themselves — a proxy that refused
        // to start over a missing directory would be a proxy nobody keeps.
        mkdirSync(dirname(path), { recursive: true });
        appendFileSync(path, line);
      });
    this.#seq = options.resumeFrom === undefined ? 0 : options.resumeFrom.seq + 1;
    this.#head = options.resumeFrom?.head ?? GENESIS_HASH;
  }

  record(fields: AuditFields, rawContent: string): void {
    const rec = buildRecord(this.#seq, this.#head, fields, rawContent, this.#options.auditKey);
    this.#append(this.#options.path, serializeRecord(rec));
    this.#head = rec.hash;
    this.#seq++;
    if (this.#options.checkpoint !== undefined && this.#seq % this.#options.checkpointEvery === 0) {
      this.#options.checkpoint.write(
        `[mcpguard] ${JSON.stringify({ event: 'audit_checkpoint', seq: this.#seq - 1, head: this.#head })}\n`,
      );
    }
  }

  /** The current chain head, for a final checkpoint at shutdown. */
  get head(): string {
    return this.#head;
  }

  /** The next sequence number, i.e. how many records have been written. */
  get count(): number {
    return this.#seq;
  }
}
