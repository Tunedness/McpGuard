// A stdio MCP server whose `slow` tool parks for a minute. It writes its pid to the file named by
// SLOW_MARKER the moment a call arrives, so a test can kill it while the call is in flight.
import { writeFileSync } from 'node:fs';
import { McpServer } from '@modelcontextprotocol/server';
import { serveStdio } from '@modelcontextprotocol/server/stdio';
import { z } from 'zod';

serveStdio(() => {
  const server = new McpServer({ name: 'stdio-upstream', version: '1.0.0' });
  server.registerTool(
    'slow',
    { description: 'Answer after a minute.', inputSchema: z.object({}) },
    async () => {
      writeFileSync(process.env.SLOW_MARKER ?? 'slow.started', String(process.pid));
      await new Promise((resolve) => setTimeout(resolve, 60_000));
      return { content: [{ type: 'text', text: 'late answer' }] };
    },
  );
  return server;
});
