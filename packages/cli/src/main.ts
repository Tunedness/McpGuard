#!/usr/bin/env node
/**
 * The `mcpguard` binary. The only file allowed to touch the process.
 *
 * Everything else takes a `CliContext` and returns an exit code, which is what
 * makes the commands testable without intercepting a global — and, in wrap
 * mode, what keeps a stray diagnostic out of the JSON-RPC stream that
 * `process.stdout` becomes. `discipline.test.ts` fails the build if any other
 * source file reaches for `process.stdout`, `process.stderr` or `process.exit`.
 *
 * `process.exitCode` rather than `process.exit()`: an exit code set here lets
 * Node finish flushing stdout and stderr, where `exit()` can truncate the last
 * write — including the error message explaining what went wrong. The one exception
 * is a command that asked to be told of a stop (`wrap`, `serve`): it leaves through
 * `exit()` once what it wrote has been handed to the OS, because Node's own way out
 * takes the signal listeners down before the process is gone (see the end of the file).
 */
import { run } from './cli.js';

const STOP_SIGNALS = ['SIGINT', 'SIGTERM'] as const;
/** The signals that already have a listener for good. */
const held = new Set<string>();

process.exitCode = await run({
  argv: process.argv.slice(2),
  stdout: process.stdout,
  stderr: process.stderr,
  env: process.env,
  cwd: process.cwd(),
  onShutdown: (listener) => {
    for (const signal of STOP_SIGNALS) {
      // Node restores the default for a signal (to end the process) the moment its last
      // listener is removed, and a `once` listener is removed before it runs: a signal that
      // arrives between that and the next `once` being added ends the process in the middle of
      // a stop, with the upstream child still running. A listener that is never removed means
      // the default is never back in force once a command has asked to be told of a stop.
      if (!held.has(signal)) {
        held.add(signal);
        process.on(signal, () => {});
      }
      process.once(signal, listener);
    }
  },
  // A short grace lets the process leave on its own (and its output drain) first; the timer
  // does not keep it alive, so it only ever fires when something else does.
  exitSoon: () => {
    setTimeout(() => process.exit(), 1_000).unref();
  },
});

// A command that asked to be told of a stop is leaving, and has done everything it owes. Node's
// own way out (the event loop running empty) takes the signal listeners down before the process
// is gone, and a SIGINT or SIGTERM that arrives in between has the default again: it ends the
// process by that signal, not with the exit code the command returned. `process.exit()` leaves
// the listeners in place until the process is gone, so it is used here, after what has been
// written has been handed to the OS (it can truncate a write that is still pending). A reader
// that has gone away (a client that closed its end of stdout) is not a reason to fail: writing to
// it can raise EPIPE, which must neither be thrown nor change the exit code, so nothing is written
// when nothing is pending and an error on the way is swallowed.
if (held.size > 0) {
  const flushed = (stream: NodeJS.WriteStream): Promise<void> =>
    new Promise((resolve) => {
      stream.on('error', () => resolve());
      if (stream.destroyed || stream.writableLength === 0) resolve();
      else stream.write('', () => resolve());
    });
  await Promise.all([flushed(process.stdout), flushed(process.stderr)]);
  process.exit();
}
