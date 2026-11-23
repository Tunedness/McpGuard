/**
 * The telemetry sink: batches security events and posts them as OTLP logs.
 *
 * Off unless the policy turns it on (ADR-003 / ADR-007): McpGuard is fully
 * functional with no collector, and a security proxy that phones home by default
 * is a line item in a procurement review. When on, events are batched and
 * flushed to the configured endpoint; a failed post is dropped rather than
 * allowed to stall the proxy — telemetry must never be able to block a call.
 */
import type { GuardPolicy, SecurityEvent, TelemetrySink } from '@tunedness/mcpguard-core';
import type { CheckpointSink } from '../audit-writer.js';
import { toLogRecord, toLogsPayload } from './otlp.js';
import { parseSyslogTarget, SyslogCheckpointSink } from './syslog.js';

/**
 * How the sink reaches its collector. Injected so tests avoid the network. The signal
 * aborts the post when the sink is being closed and has run out of patience.
 */
export type Poster = (payload: unknown, signal?: AbortSignal) => Promise<void>;

/** How the sink is configured. */
export interface TelemetryOptions {
  readonly service: string;
  readonly post: Poster;
  readonly batchSize?: number;
  readonly onError?: (error: Error) => void;
}

/** A batching, best-effort OTLP telemetry sink. */
export class OtlpTelemetrySink implements TelemetrySink {
  readonly #service: string;
  readonly #post: Poster;
  readonly #batchSize: number;
  readonly #onError: (error: Error) => void;
  #batch: Record<string, unknown>[] = [];
  /** Posts under way, so a closing flush waits for those a full batch already started. */
  readonly #posting = new Set<Promise<void>>();
  /** Aborted when a closing flush runs out of time: every post under way, and any later one, gives up. */
  readonly #giveUp = new AbortController();

  constructor(options: TelemetryOptions) {
    this.#service = options.service;
    this.#post = options.post;
    this.#batchSize = options.batchSize ?? 32;
    this.#onError = options.onError ?? (() => {});
  }

  emit(event: SecurityEvent): void {
    this.#batch.push(toLogRecord(event, this.#service));
    if (this.#batch.length >= this.#batchSize) void this.flush();
  }

  /**
   * Sends what is buffered and waits for every post under way, so a process that is
   * ending can be sure its last events left. Errors are reported, never thrown at the caller.
   *
   * With `timeoutMs` the wait is bounded: when it runs out the posts still under way are
   * aborted (and reported as failed), so a collector that never answers cannot hold the caller.
   */
  async flush(options: { readonly timeoutMs?: number } = {}): Promise<void> {
    if (this.#batch.length > 0) {
      const records = this.#batch;
      this.#batch = [];
      const posting = this.#send(records);
      this.#posting.add(posting);
      void posting.finally(() => this.#posting.delete(posting));
    }
    let timer: ReturnType<typeof setTimeout> | undefined;
    if (options.timeoutMs !== undefined) {
      timer = setTimeout(() => this.#giveUp.abort(), options.timeoutMs);
    }
    try {
      await Promise.all([...this.#posting]);
    } finally {
      clearTimeout(timer);
    }
  }

  async #send(records: Record<string, unknown>[]): Promise<void> {
    try {
      await this.#post(toLogsPayload(records, this.#service), this.#giveUp.signal);
    } catch (error) {
      this.#onError(error instanceof Error ? error : new Error(String(error)));
    }
  }
}

/** A checkpoint sink that can say when what it was handed has come to an outcome, if it can. */
export type SettlingCheckpointSink = CheckpointSink & {
  settled?: (timeoutMs: number) => Promise<void>;
};

/** How long the end of a session may spend getting its last telemetry out, all told. */
const CLOSE_BUDGET_MS = 3_000;
/** Of which, at most this long waiting for the last checkpoint to fail or not (see `settled`). */
const SETTLE_BUDGET_MS = 1_000;
/** What the post is left even when the checkpoint used up its share. */
const MIN_POST_MS = 500;

/**
 * What a session does last: gets its remaining telemetry out, within a bound of its own.
 *
 * The final audit checkpoint may fail some ticks after it was written (a syslog peer that
 * refuses the connection), and that failure is itself a `security_event`: so the checkpoint
 * sink settles first, then the batch is flushed. Both waits are bounded, and nothing here
 * throws, so a dead syslog peer or collector costs a few seconds at exit and no more. The
 * caller has already released the audit lock; nothing here holds it.
 */
export async function flushTelemetryAtClose(parts: {
  readonly checkpoint?: SettlingCheckpointSink | undefined;
  readonly otlp?: OtlpTelemetrySink | undefined;
}): Promise<void> {
  const started = Date.now();
  try {
    await parts.checkpoint?.settled?.(SETTLE_BUDGET_MS);
  } catch {
    // A sink that cannot say is a sink that is waited for no longer.
  }
  const left = Math.max(MIN_POST_MS, CLOSE_BUDGET_MS - (Date.now() - started));
  await parts.otlp?.flush({ timeoutMs: left });
}

/** A no-op sink, for when telemetry is off. */
export const NULL_TELEMETRY: TelemetrySink = { emit: () => {} };

/**
 * Where the audit writer publishes its chain-head checkpoint, per `audit.checkpoint_to`.
 *
 * `stderr` is the host's own stream and `none` is no sink. `syslog` is a socket
 * whose every failure goes to `onError` (see `syslog.ts` for what each transport
 * can tell). The policy schema requires and vets the target before anything gets
 * here, so a missing or unparsable one is a bug, not an operator mistake, and
 * throws at startup rather than running with a checkpoint that goes nowhere.
 *
 * @throws {Error} when `checkpoint_to` is `syslog` and the target is absent or invalid.
 */
export function checkpointSinkFor(
  audit: GuardPolicy['audit'],
  stderr: CheckpointSink,
  onError: (error: Error) => void,
): SettlingCheckpointSink | undefined {
  if (audit.checkpoint_to === 'stderr') return stderr;
  if (audit.checkpoint_to !== 'syslog') return undefined;
  if (audit.syslog.target === undefined) {
    throw new Error('audit.checkpoint_to is syslog but audit.syslog.target is not set');
  }
  return new SyslogCheckpointSink({
    address: parseSyslogTarget(audit.syslog.target),
    facility: audit.syslog.facility,
    onError,
  });
}

/** What a failed checkpoint is reported through. */
export interface CheckpointFailureOptions {
  /** The host's stderr diagnostic: `(event, detail)`. */
  readonly out: (event: string, detail: Record<string, unknown>) => void;
  readonly telemetry: TelemetrySink;
  readonly clock: () => number;
  /** The session and server the event is filed under; the checkpoint belongs to neither call. */
  readonly sessionId: string;
  readonly serverName: string;
}

/**
 * Turns a checkpoint that did not leave cleanly into the two records an operator
 * can see: a `checkpoint_error` line on stderr and a `security_event`
 * (`audit_checkpoint`, action `checkpoint_failed`). A checkpoint is what proves
 * the audit file was not swapped; one that went missing is a fact about the
 * audit trail, so it is never only a log line.
 */
export function checkpointFailureReporter(
  options: CheckpointFailureOptions,
): (error: Error) => void {
  return (error) => {
    const raw = (error as NodeJS.ErrnoException).code;
    // The code goes into an event field: only an identifier-shaped one, never free text.
    const code = typeof raw === 'string' && /^[A-Z][A-Z0-9_]{1,40}$/.test(raw) ? raw : 'ERROR';
    options.out('checkpoint_error', { sink: 'syslog', code, message: error.message });
    options.telemetry.emit({
      type: 'security_event',
      kind: 'audit_checkpoint',
      at: options.clock(),
      sessionId: options.sessionId,
      serverName: options.serverName,
      toolName: undefined,
      score: undefined,
      action: 'checkpoint_failed',
      evidence: [`syslog.${code}`],
    });
  };
}
