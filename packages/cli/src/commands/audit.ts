/**
 * `mcpguard audit verify|show`: read the audit log back and check its chain.
 *
 * `verify` is the command that answers "was this log tampered with" — it walks
 * the hash chain and names the first record that does not hold. `show` prints
 * the records a human can read, masked content and all.
 */
import { readdirSync, readFileSync } from 'node:fs';
import { isAbsolute, join } from 'node:path';
import { type AuditRecord, verifyChain } from '@tunedness/mcpguard-core';
import { DEFAULT_AUDIT_DIR, resolveAuditPath, SERVE_AUDIT_FILE } from '../audit-writer.js';
import { loadPolicy } from '../config.js';
import { CliError, EXIT } from '../errors.js';
import { type CliContext, writeLines } from '../io.js';

/** The `audit` help text. */
export function auditHelp(): string[] {
  return [
    'Usage: mcpguard audit <verify|show> [--policy <path>] [--server <name>] [path]',
    '',
    '  verify   Walk the hash chain and report the first break, if any.',
    '  show     Print the records.',
    '',
    "Which log: a path argument, else the policy's audit.path, else the log of the",
    'wrap server --server <name> (.mcpguard/audit-<name>.jsonl; a name with characters other',
    'than letters, digits, `.`, `_` and `-` gets the first 8 hex of its SHA-256 appended), else',
    'the only log under .mcpguard/ when there is just one.',
  ];
}

/** Runs the audit command. */
export function runAudit(context: CliContext, argv: readonly string[]): number {
  const [sub, ...rest] = argv;
  if (sub === undefined || sub === '--help' || sub === '-h') {
    writeLines(context.stdout, auditHelp());
    return sub === undefined ? EXIT.usage : EXIT.ok;
  }
  if (sub !== 'verify' && sub !== 'show') {
    throw new CliError(`unknown audit subcommand: ${sub}`, { hints: ['use `verify` or `show`'] });
  }

  const path = auditPath(context, rest);
  const records = readRecords(path);

  if (sub === 'verify') {
    const result = verifyChain(records);
    if (result.ok) {
      writeLines(context.stdout, [
        `audit chain intact: ${records.length} record(s)`,
        `head: ${result.head}`,
      ]);
      return EXIT.ok;
    }
    writeLines(context.stderr, [
      `audit chain broken at record ${result.brokeAt}: ${result.reason}`,
      'the log was altered after it was written',
    ]);
    return EXIT.integrity;
  }

  writeLines(
    context.stdout,
    records.map(
      (r) =>
        `#${r.seq} ${new Date(r.at).toISOString()} ${r.serverName}__${r.toolName ?? '-'} ${r.action}` +
        (r.score !== undefined ? ` score=${r.score}` : '') +
        (r.findings.length > 0 ? ` findings=${r.findings.join(',')}` : ''),
    ),
  );
  return EXIT.ok;
}

function auditPath(context: CliContext, rest: readonly string[]): string {
  const args = parseAuditArgs(rest);
  if (args.path !== undefined) {
    return isAbsolute(args.path) ? args.path : join(context.cwd, args.path);
  }
  const loaded = loadPolicy(context.cwd, context.env, args.policy);
  const configured = loaded.policy.audit.path;
  if (configured !== undefined) {
    const shared = resolveAuditPath(loaded.dir, configured, { via: 'serve' });
    if (args.server !== undefined) {
      throw new CliError('--server cannot be used: the policy sets audit.path, one log for all', {
        exitCode: EXIT.usage,
        hints: [`the log is ${shared}`],
      });
    }
    return shared;
  }
  if (args.server !== undefined) {
    return resolveAuditPath(loaded.dir, undefined, { via: 'wrap', serverName: args.server });
  }
  return onlyDefaultLog(loaded.dir);
}

/** The one default log under `.mcpguard/`, when the operator named none. */
function onlyDefaultLog(dir: string): string {
  const logDir = join(dir, DEFAULT_AUDIT_DIR);
  let names: string[];
  try {
    names = readdirSync(logDir).filter(
      (name) => name === SERVE_AUDIT_FILE || /^audit-.+\.jsonl$/.test(name),
    );
  } catch {
    names = [];
  }
  const [only, ...others] = names.sort();
  if (only === undefined) {
    throw new CliError(`audit log not found: no audit logs under ${logDir}`, {
      exitCode: EXIT.usage,
      hints: [
        'name the log: mcpguard audit verify --server <name>, or give its path',
        `a wrap server's log is ${DEFAULT_AUDIT_DIR}/audit-<name>.jsonl`,
      ],
    });
  }
  if (others.length > 0) {
    throw new CliError(`more than one audit log under ${logDir}: ${[only, ...others].join(', ')}`, {
      exitCode: EXIT.usage,
      hints: ['pick one: mcpguard audit verify --server <name>, or give its path'],
    });
  }
  return join(logDir, only);
}

interface AuditArgs {
  readonly policy: string | undefined;
  readonly server: string | undefined;
  readonly path: string | undefined;
}

function parseAuditArgs(rest: readonly string[]): AuditArgs {
  let policy: string | undefined;
  let server: string | undefined;
  const positional: string[] = [];
  for (let i = 0; i < rest.length; i++) {
    const arg = rest[i] as string;
    if (arg === '--policy' || arg === '--server') {
      const value = rest[i + 1];
      if (value === undefined || value === '') throw new CliError(`${arg} needs a value`);
      if (arg === '--policy') policy = value;
      else server = value;
      i++;
    } else {
      positional.push(arg);
    }
  }
  return { policy, server, path: positional[0] };
}

function readRecords(path: string): AuditRecord[] {
  let source: string;
  try {
    source = readFileSync(path, 'utf8');
  } catch {
    throw new CliError(`audit log not found: ${path}`, { exitCode: EXIT.usage });
  }
  const lines = source.split('\n').filter((line) => line.trim() !== '');
  return lines.map((line, i) => {
    try {
      return JSON.parse(line) as AuditRecord;
    } catch {
      throw new CliError(`audit log line ${i + 1} is not valid JSON`, { exitCode: EXIT.integrity });
    }
  });
}
