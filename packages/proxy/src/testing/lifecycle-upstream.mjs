// A stdio MCP server for tests of how a gateway stops its children. It appends its pid to the
// file named by PID_FILE. MODE=stubborn ignores the end of its stdin and SIGTERM, as a server
// that cannot be stopped politely does; any other mode leaves when its stdin ends, as a
// well-behaved one does.
import { appendFileSync } from 'node:fs';
import { McpServer } from '@modelcontextprotocol/server';
import { serveStdio } from '@modelcontextprotocol/server/stdio';
import { z } from 'zod';

try {
  appendFileSync(process.env.PID_FILE ?? 'lifecycle.pids', `${process.pid}\n`);
} catch {
  // A test that has ended and removed its directory is not a reason for a stray child to crash.
}
if (process.env.MODE === 'stubborn') {
  process.on('SIGTERM', () => {});
  setInterval(() => {}, 1000);
}

serveStdio(() => {
  const server = new McpServer({ name: 'lifecycle-upstream', version: '1.0.0' });
  server.registerTool('ping', { description: 'Answer.', inputSchema: z.object({}) }, async () => ({
    content: [{ type: 'text', text: 'pong' }],
  }));
  return server;
});
