// A minimal MCP server whose one tool, `slow`, answers only after a delay. It writes
// `slow.started` into its working directory the moment a call arrives, so a test can
// signal the wrapping process while that call is in flight and be sure it is.
import { writeFileSync } from 'node:fs';
import { McpServer } from '@modelcontextprotocol/server';
import { serveStdio } from '@modelcontextprotocol/server/stdio';
import { z } from 'zod';

serveStdio(() => {
  const server = new McpServer({ name: 'slow-server', version: '1.0.0' });
  server.registerTool(
    'slow',
    {
      description: 'Answer after `ms` milliseconds.',
      inputSchema: z.object({ ms: z.number() }),
    },
    async ({ ms }) => {
      writeFileSync('slow.started', String(process.pid));
      await new Promise((resolve) => setTimeout(resolve, ms));
      return { content: [{ type: 'text', text: 'late answer' }] };
    },
  );
  return server;
});
