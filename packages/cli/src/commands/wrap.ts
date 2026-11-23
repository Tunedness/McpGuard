/**
 * `mcpguard wrap -- <server-cmd>`: guard one stdio MCP server.
 *
 * One wrapped child is one connection is one session, identified by a ULID
 * minted here — the exact, heuristic-free session id the records are tied
 * together by (ADR-006). The caller's identity is a separate thing, resolved
 * through the ADR-010 ladder. This command loads the policy and the ruleset, builds the
 * gates, mints the session, opens the audit writer, and hands the lot to the
 * proxy. Everything it writes goes to stderr; stdout belongs to the agent's
 * JSON-RPC stream.
 */
import { compilePolicy, escapeUnsafeJson, type TelemetrySink } from '@tunedness/mcpguard-core';
import { eraOf, listAllTools, type WrapHandle, wrapStdioServer } from '@tunedness/mcpguard-proxy';
import { openAudit, reportLockTakeover, resolveAuditPath } from '../audit-writer.js';
import { loadPolicy, resolveAgainst } from '../config.js';
import { CliError, EXIT, messageOf } from '../errors.js';
import { type CliContext, writeLines } from '../io.js';
import { buildJudge } from '../judge/index.js';
import { fileLockStore } from '../lock-file.js';
import { assertPolicyRunnable, readKey } from '../preflight.js';
import { loadShippedRuleset } from '../ruleset.js';
import { buildGates, resolveIdentity } from '../runtime.js';
import { checkServerName, reportUnmatchedServer } from '../server-name.js';
import {
  checkpointFailureReporter,
  checkpointSinkFor,
  flushTelemetryAtClose,
  NULL_TELEMETRY,
  OtlpTelemetrySink,
  type Poster,
} from '../telemetry/sink.js';
import { ulid } from '../ulid.js';
import { parseWrapArgs } from './wrap-args.js';

/** Flags `wrap` accepts before the `--`. */
export function wrapHelp(): string[] {
  return [
    'Usage: mcpguard wrap [options] -- <server-command> [server-args...]',
    '',
    'Options:',
    '  --policy <path>   Policy file (default: search up from cwd)',
    '  --name <name>     Name the wrapped server goes by in rules and the log',
    '  --identity <name> Who the caller is, for role mapping (or set MCPGUARD_IDENTITY)',
    '  --help            Show this help',
  ];
}

/** Runs the wrap command. */
export async function runWrap(context: CliContext, argv: readonly string[]): Promise<number> {
  const parsed = parseWrapArgs(argv);
  if (parsed.help) {
    writeLines(context.stdout, wrapHelp());
    return EXIT.ok;
  }
  if (parsed.command === undefined) {
    throw new CliError('wrap needs a server command after `--`', {
      hints: ['example: mcpguard wrap -- node server.mjs'],
    });
  }

  if (parsed.identity !== undefined && parsed.identity.trim() === '') {
    throw new CliError('--identity needs a value', {
      hints: ['example: mcpguard wrap --identity alice -- node server.mjs'],
    });
  }

  // An identity the operator tried to set and left empty is a mistake to stop
  // on, not a reason to fall through to the rung the client controls. When
  // `--identity` is given the env rung is never read, so a stray empty export
  // is harmless and does not stop the start.
  const envIdentity = context.env.MCPGUARD_IDENTITY;
  if (parsed.identity === undefined && envIdentity !== undefined && envIdentity.trim() === '') {
    throw new CliError('MCPGUARD_IDENTITY is set but empty', {
      hints: ['give it a value, or unset it to resolve the identity from clientInfo'],
    });
  }

  const loaded = loadPolicy(context.cwd, context.env, parsed.policy);
  assertPolicyRunnable(loaded.policy, context.env);
  const ruleset = loadShippedRuleset();
  const serverName = parsed.name ?? 'server';
  // Everything under `servers.<name>` is read under this name: a name the policy
  // does not carry runs unrestricted, so under `enforce` it is refused here.
  const unmatched = checkServerName(loaded.policy, serverName, 'wrap', parsed.name !== undefined);
  const sessionId = ulid();
  const compiled = compilePolicy(loaded.policy);

  const otlp =
    loaded.policy.telemetry.enabled && loaded.policy.telemetry.endpoint !== undefined
      ? new OtlpTelemetrySink({
          service: loaded.policy.telemetry.service_name,
          post: otlpPoster(
            loaded.policy.telemetry.endpoint,
            headersFrom(context.env, loaded.policy.telemetry.headers_env),
          ),
          onError: (error) =>
            context.stderr.write(
              `[mcpguard] ${JSON.stringify({ event: 'telemetry_error', message: error.message })}\n`,
            ),
        })
      : undefined;
  const telemetry: TelemetrySink = otlp ?? NULL_TELEMETRY;
  // Without `--name` the server is called "server" in the rules and the records, and two
  // unnamed wraps of different upstreams would share one log: its file name is derived from
  // the command instead (ADR-004, 2026-11-23 amendment).
  const auditPath = resolveAuditPath(
    loaded.dir,
    loaded.policy.audit.path,
    parsed.name === undefined
      ? { via: 'wrap', unnamed: { command: parsed.command, args: parsed.args } }
      : { via: 'wrap', serverName },
  );
  const checkpointSink = loaded.policy.audit.enabled
    ? checkpointSinkFor(
        loaded.policy.audit,
        context.stderr,
        checkpointFailureReporter({
          out: (event, detail) =>
            context.stderr.write(
              `[mcpguard] ${escapeUnsafeJson(JSON.stringify({ event, session: sessionId, ...detail }))}\n`,
            ),
          telemetry,
          clock: Date.now,
          sessionId,
          serverName,
        }),
      )
    : undefined;
  // One writer per log (ADR-004): the lock comes before the chain tail is read, and the
  // tail continues the chain an earlier process left. A log held by a live process, or
  // one that cannot be continued, stops the start here, before anything is spawned.
  const opened = loaded.policy.audit.enabled
    ? openAudit(
        {
          path: auditPath,
          auditKey:
            loaded.policy.audit.key_env !== undefined
              ? context.env[loaded.policy.audit.key_env]
              : undefined,
          checkpointEvery: loaded.policy.audit.checkpoint_every,
          // A checkpoint that goes missing is reported on stderr and as a security event.
          checkpoint: checkpointSink,
        },
        undefined,
        loaded.policy.audit.path === undefined ? 'wrap-default' : 'policy',
      )
    : undefined;
  const audit = opened?.writer;
  try {
    if (
      opened !== undefined &&
      parsed.name === undefined &&
      loaded.policy.audit.path === undefined
    ) {
      // The path is derived, so say which one it is: it is where `audit verify` has to look.
      context.stderr.write(
        `[mcpguard] ${escapeUnsafeJson(JSON.stringify({ event: 'audit_path', session: sessionId, path: auditPath, derivedFrom: 'the upstream command (no --name given)' }))}\n`,
      );
    }
    if (opened?.lock.tookOverFrom !== undefined) {
      reportLockTakeover(
        opened.lock.tookOverFrom,
        auditPath,
        (event, detail) =>
          context.stderr.write(
            `[mcpguard] ${escapeUnsafeJson(JSON.stringify({ event, session: sessionId, ...detail }))}\n`,
          ),
        telemetry,
        Date.now,
        sessionId,
        serverName,
      );
    }

    if (unmatched !== undefined) {
      reportUnmatchedServer(
        unmatched,
        (event, detail) =>
          context.stderr.write(
            `[mcpguard] ${escapeUnsafeJson(JSON.stringify({ event, session: sessionId, ...detail }))}\n`,
          ),
        telemetry,
        Date.now,
        sessionId,
      );
    }

    // Off unless the policy turns it on; then one judge, one breaker, for this process.
    const judge = buildJudge(loaded.policy, {
      headers: headersFrom(context.env, loaded.policy.judge.headers_env),
      clock: () => Date.now(),
      onUnavailable: (info) => {
        context.stderr.write(
          `[mcpguard] ${JSON.stringify({ event: 'judge_error', session: sessionId, reason: 'circuit_open', ...info })}\n`,
        );
        telemetry.emit({
          type: 'security_event',
          kind: 'judge_unavailable',
          at: Date.now(),
          sessionId,
          serverName,
          toolName: undefined,
          score: undefined,
          action: 'none',
          evidence: ['judge.circuit_open'],
        });
      },
    });

    // The bridge exists only once the client's first message has named an era, and
    // the identity ladder and the manifest gate read from it, so it is reached
    // through the running wrap. A call that arrives before it is set sees no
    // identity, which fails towards the policy's default, never towards a role.
    let wrap: WrapHandle | undefined;
    const clientName = (): string | undefined => {
      const downstream: DownstreamView | undefined = wrap?.current()?.server;
      const negotiated = downstream?.getNegotiatedProtocolVersion();
      // ADR-010: the modern era has no `initialize`, so there is no rung to read.
      if (negotiated === undefined || eraOf(negotiated) === 'modern') return undefined;
      return downstream?.getClientVersion()?.name;
    };

    const gates = buildGates({
      policy: loaded.policy,
      compiledPolicy: compiled,
      ruleset,
      serverName,
      sessionId,
      sessionExact: true,
      resolveIdentity: () =>
        resolveIdentity({
          flag: parsed.identity,
          env: context.env.MCPGUARD_IDENTITY,
          clientName: clientName(),
        }),
      correlationKey: readKey(context.env, loaded.policy.pii.correlation_key_env),
      audit,
      lock: loaded.policy.lock.enabled
        ? fileLockStore(resolveAgainst(loaded.dir, loaded.policy.lock.path))
        : undefined,
      fetchTools: async () => {
        const upstream = wrap?.current()?.client;
        if (upstream === undefined) throw new Error('the upstream is not connected yet');
        return listAllTools(upstream);
      },
      clock: () => Date.now(),
      telemetry,
      judge,
      onEvent: (event, detail) =>
        context.stderr.write(
          `[mcpguard] ${escapeUnsafeJson(JSON.stringify({ event, session: sessionId, ...detail }))}\n`,
        ),
    });

    // Armed before anything is spawned, so a signal during start is not lost.
    const stops = stopRequests(context);
    try {
      wrap = await wrapStdioServer({
        command: parsed.command,
        args: parsed.args,
        clientName: 'mcpguard',
        gates,
        onError: (error) =>
          context.stderr.write(
            `[mcpguard] ${JSON.stringify({ event: 'error', message: error.message })}\n`,
          ),
      });
      // Runs until the client goes away (stdin ends), the wrapped server does, or the
      // operator stops the process (SIGINT/SIGTERM).
      const stoppedBySignal = await Promise.race([
        wrap.closed.then(() => false),
        stops.first.then(() => true),
      ]);
      if (stoppedBySignal) {
        context.stderr.write(
          `[mcpguard] ${JSON.stringify({ event: 'shutdown_requested', session: sessionId })}\n`,
        );
      }
      // The answers already owed go out first, as when the client hangs up; then the
      // child is stopped, and this returns once it is, so the exit code is not reported
      // while the server is still running. A second stop request runs out of patience:
      // the child is killed, which also ends the wait for a call it was still answering.
      // Further requests change nothing, and none falls back to the default that would
      // end this process with the child still running.
      const handle = wrap;
      let stopped = false;
      void stops.second.then(() => {
        if (stopped) return;
        context.stderr.write(
          `[mcpguard] ${JSON.stringify({ event: 'shutdown_forced', session: sessionId })}\n`,
        );
        handle.kill();
      });
      try {
        await handle.drain();
        await handle.close();
      } finally {
        stopped = true;
      }
      // A stop the operator asked for is a normal end, as is a client that hangs up; a
      // server that vanished is not.
      if (stoppedBySignal) return EXIT.ok;
      return wrap.endedBy() === 'upstream' ? EXIT.runtime : EXIT.ok;
    } catch (error) {
      throw new CliError(`wrap failed: ${messageOf(error)}`, {
        exitCode: EXIT.runtime,
        cause: error,
      });
    }
  } finally {
    // The session's last records go out under a published head, then the log is free, then
    // what the telemetry sink still holds is sent: a session shorter than a batch would
    // otherwise end with its security events unsent (ADR-007), the one a failed final
    // checkpoint raises included. Bounded, and never throws.
    try {
      audit?.finalCheckpoint();
    } finally {
      try {
        opened?.lock.release();
      } finally {
        await flushTelemetryAtClose({ checkpoint: checkpointSink, otlp });
      }
    }
  }
}

/**
 * The operator's requests to stop, as two promises: `first` settles on the first
 * SIGINT/SIGTERM, `second` on the next. `onShutdown` listeners are one-shot, so every
 * request arms a fresh one: a later request must never find no listener, because the
 * default for a signal is to end the process with the child still running. One signal
 * can reach several of the listeners left behind (they sit on both signals); they run
 * in the same emit, so those calls are counted as the one request they are.
 */
function stopRequests(context: CliContext): { first: Promise<void>; second: Promise<void> } {
  let requests = 0;
  let counting = true;
  let settleFirst: () => void = () => {};
  let settleSecond: () => void = () => {};
  const first = new Promise<void>((resolve) => {
    settleFirst = resolve;
  });
  const second = new Promise<void>((resolve) => {
    settleSecond = resolve;
  });
  const onStop = (): void => {
    if (!counting) return;
    counting = false;
    setImmediate(() => {
      counting = true;
    });
    requests += 1;
    if (requests === 1) settleFirst();
    else if (requests === 2) settleSecond();
    context.onShutdown?.(onStop);
  };
  context.onShutdown?.(onStop);
  return { first, second };
}

/** The slice of the downstream `Server` the identity ladder reads. */
interface DownstreamView {
  getClientVersion(): { name: string } | undefined;
  getNegotiatedProtocolVersion(): string | undefined;
}

/**
 * How long one post to the collector may take while the process runs. The end of a session
 * bounds its own last flush much tighter (see `flushTelemetryAtClose`); this one only keeps a
 * collector that never answers from holding a post, and its batch, forever.
 */
const POST_TIMEOUT_MS = 30_000;

/** A best-effort OTLP/HTTP JSON poster. A failed post is reported, never thrown. */
export function otlpPoster(endpoint: string, headers: Record<string, string>): Poster {
  return async (payload, signal) => {
    const response = await fetch(endpoint, {
      method: 'POST',
      headers: { 'content-type': 'application/json', ...headers },
      body: JSON.stringify(payload),
      signal:
        signal === undefined
          ? AbortSignal.timeout(POST_TIMEOUT_MS)
          : AbortSignal.any([signal, AbortSignal.timeout(POST_TIMEOUT_MS)]),
    });
    try {
      if (!response.ok) throw new Error(`collector responded ${response.status}`);
    } finally {
      // The answer is not read: a collector that streams or never ends one must not hold the post.
      await response.body?.cancel().catch(() => {});
    }
  };
}

/** Parses `KEY=value,KEY2=value2` from the named environment variable. */
export function headersFrom(
  env: Readonly<Record<string, string | undefined>>,
  headersEnv: string | undefined,
): Record<string, string> {
  const raw = headersEnv !== undefined ? env[headersEnv] : undefined;
  if (raw === undefined) return {};
  const out: Record<string, string> = {};
  for (const pair of raw.split(',')) {
    const [key, ...rest] = pair.split('=');
    if (key !== undefined && rest.length > 0) out[key.trim()] = rest.join('=').trim();
  }
  return out;
}
