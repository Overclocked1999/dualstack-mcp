#!/usr/bin/env node
import { main } from "./cli.js";

main(process.argv.slice(2)).then(
  (code) => {
    if (code >= 0) process.exitCode = code; // -1 means the MCP server is running
  },
  (e: unknown) => {
    process.stderr.write(`dualstack-mcp: ${(e as Error).message}\n`);
    process.exitCode = 1;
  },
);
