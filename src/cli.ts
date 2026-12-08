#!/usr/bin/env node
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { configFromEnv } from "./guard.js";
import { createServer } from "./server.js";
import { VERSION } from "./version.js";

const HELP = `dualstack-mcp ${VERSION}
Network and web security diagnostics for AI assistants (MCP server).

Usage:
  dualstack-mcp              Start the MCP server on stdio (what MCP clients run)
  dualstack-mcp --version    Print the version
  dualstack-mcp --help       Show this help

Environment:
  DUALSTACK_ALLOW_PRIVATE=1  Allow private, loopback and link-local targets
  DUALSTACK_TIMEOUT_MS=5000  Network timeout per operation (500-60000)
`;

async function main(argv: string[]) {
  if (argv.includes("--version") || argv.includes("-v")) return void process.stdout.write(`${VERSION}\n`);
  if (argv.includes("--help") || argv.includes("-h")) return void process.stdout.write(HELP);
  const server = createServer(configFromEnv());
  await server.connect(new StdioServerTransport());
  // stdout belongs to the protocol; log to stderr only.
  process.stderr.write(`dualstack-mcp ${VERSION} running on stdio\n`);
}

main(process.argv.slice(2)).catch((err) => {
  process.stderr.write(`dualstack-mcp: ${(err as Error).message}\n`);
  process.exit(1);
});
