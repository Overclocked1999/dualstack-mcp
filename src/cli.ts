import { parseArgs } from "node:util";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { configFromEnv, type Config } from "./guard.js";
import { createServer } from "./server.js";
import { renderMarkdown } from "./terminal.js";
import { VERSION } from "./version.js";
import { dnsLookup, formatDns, RECORD_TYPES, type RecordType } from "./tools/dns.js";
import { dualstackCheck, formatDualstack } from "./tools/dualstack.js";
import { formatTls, tlsInspect } from "./tools/tls.js";
import { formatHeaders, headersAudit } from "./tools/headers.js";
import { formatPorts, portCheck } from "./tools/ports.js";
import { emailSecurity, formatEmail } from "./tools/email.js";
import { formatAudit, siteAudit } from "./tools/audit.js";
import { formatProbes, parseProbes, probeStatus } from "./tools/probe.js";

const HELP = `dualstack-mcp ${VERSION}
Network and web security diagnostics, as an MCP server and a CLI.

Usage:
  dualstack-mcp                         Start the MCP server on stdio (what MCP clients run)
  dualstack-mcp audit   <host>          Full audit: IPv4/IPv6, TLS, headers, email, CAA
  dualstack-mcp check   <host>          IPv4/IPv6 reachability          [--port 443]
  dualstack-mcp dns     <name>          DNS records                      [--type A,MX]
  dualstack-mcp tls     <host>          TLS certificate and connection   [--port 443]
  dualstack-mcp headers <url>           Security headers grade
  dualstack-mcp email   <domain>        SPF, DMARC, DKIM, MTA-STS        [--selector google]
  dualstack-mcp ports   <host>          TCP port check                   [--ports 22,80,443]
  dualstack-mcp probe   [name]          Read your dualstack-probe devices (needs DUALSTACK_PROBES)

Options:
  --resolver <r>        DNS resolver: system, cloudflare, google, quad9, or an IP[:port]
  --json                Print structured JSON instead of a report
  --fail-under <min>    Exit with code 2 below this score (0-100) or grade (A+..F); audit, headers, email
  --allow-private       Allow private, loopback and link-local targets
  --timeout <ms>        Network timeout per operation (default 5000)
  --no-color            Disable colours
  -v, --version         Print the version
  -h, --help            Show this help

Environment:
  DUALSTACK_ALLOW_PRIVATE=1, DUALSTACK_TIMEOUT_MS=5000  (same as the options above)
  DUALSTACK_PROBES=home=http://homelab-probe.local     dualstack-probe devices for "probe"
`;

/** Lowest score of each grade, matching grade() in tools/headers.ts. */
export const GRADE_MIN: Record<string, number> = { "A+": 95, A: 85, B: 70, C: 55, D: 40, E: 25, F: 0 };

/** "--fail-under 70" or "--fail-under B" → minimum score. */
export function minScore(v: string): number {
  const g = GRADE_MIN[v.trim().toUpperCase()];
  if (g !== undefined) return g;
  const n = Number(v);
  if (v.trim() === "" || !Number.isFinite(n) || n < 0 || n > 100) throw new Error(`--fail-under must be a score from 0 to 100 or a grade (A+, A, B, C, D, E, F), not "${v}".`);
  return n;
}

type Job = { run: (cfg: Config) => Promise<object>; format: (r: never) => string; score?: (r: never) => number };

function job(cmd: string, target: string, v: Record<string, string | boolean | undefined>): Job {
  const port = v.port ? Number(v.port) : undefined;
  if (port !== undefined && (!Number.isInteger(port) || port < 1 || port > 65535)) throw new Error(`Invalid --port: ${v.port}`);
  switch (cmd) {
    case "audit":
      return { run: (c) => siteAudit({ host: target, resolver: v.resolver as string | undefined }, c), format: formatAudit as Job["format"], score: ((r: { score: number }) => r.score) as Job["score"] };
    case "check":
      return { run: (c) => dualstackCheck({ host: target, port }, c), format: formatDualstack as Job["format"] };
    case "dns": {
      const types = v.type ? String(v.type).toUpperCase().split(",").map((s) => s.trim()) : undefined;
      for (const t of types ?? []) if (!RECORD_TYPES.includes(t as RecordType)) throw new Error(`Unknown record type ${t}. Use: ${RECORD_TYPES.join(", ")}`);
      const resolver = (v.resolver as string | undefined) ?? "system";
      return { run: (c) => dnsLookup({ name: target, types: types as RecordType[] | undefined, resolver }, c), format: formatDns as Job["format"] };
    }
    case "tls":
      return { run: (c) => tlsInspect({ host: target, port }, c), format: formatTls as Job["format"] };
    case "headers":
      return { run: (c) => headersAudit({ url: target }, c), format: formatHeaders as Job["format"], score: ((r: { score: number }) => r.score) as Job["score"] };
    case "email":
      return {
        run: (c) => emailSecurity({ domain: target, resolver: v.resolver as string | undefined, dkimSelectors: v.selector ? String(v.selector).split(",") : undefined }, c),
        format: formatEmail as Job["format"],
        score: ((r: { score: number }) => r.score) as Job["score"],
      };
    case "ports": {
      const ports = v.ports ? String(v.ports).split(",").map((p) => Number(p.trim())) : undefined;
      return { run: (c) => portCheck({ host: target, ports }, c), format: formatPorts as Job["format"] };
    }
    default:
      throw new Error(`Unknown command "${cmd}". Run dualstack-mcp --help.`);
  }
}

export async function main(argv: string[], out: NodeJS.WritableStream = process.stdout, err: NodeJS.WritableStream = process.stderr): Promise<number> {
  const { values, positionals } = parseArgs({
    args: argv,
    allowPositionals: true,
    options: {
      json: { type: "boolean" },
      "fail-under": { type: "string" },
      "allow-private": { type: "boolean" },
      timeout: { type: "string" },
      "no-color": { type: "boolean" },
      port: { type: "string" },
      ports: { type: "string" },
      type: { type: "string" },
      resolver: { type: "string" },
      selector: { type: "string" },
      version: { type: "boolean", short: "v" },
      help: { type: "boolean", short: "h" },
    },
  });

  if (values.version) return void out.write(`${VERSION}\n`), 0;
  if (values.help) return void out.write(HELP), 0;

  const cfg = configFromEnv();
  if (values["allow-private"]) cfg.allowPrivate = true;
  if (values.timeout) {
    const t = Number(values.timeout);
    if (!Number.isFinite(t) || t < 500 || t > 60_000) throw new Error("--timeout must be between 500 and 60000 ms");
    cfg.timeoutMs = t;
  }

  if (!positionals.length) {
    const server = createServer(cfg);
    await server.connect(new StdioServerTransport());
    // stdout belongs to the protocol; log to stderr only.
    err.write(`dualstack-mcp ${VERSION} running on stdio\n`);
    return -1; // keep running
  }

  const [cmd, target] = positionals as [string, string | undefined];
  if (cmd === "probe") {
    const result = await probeStatus({ name: target }, cfg, parseProbes(process.env.DUALSTACK_PROBES));
    const tty = "isTTY" in out && !!(out as NodeJS.WriteStream).isTTY;
    const color = !values["no-color"] && !values.json && !process.env.NO_COLOR && (tty || !!process.env.FORCE_COLOR);
    out.write(values.json ? `${JSON.stringify(result, null, 2)}\n` : `\n${renderMarkdown(formatProbes(result), { color, width: Math.min(110, (out as NodeJS.WriteStream).columns || 100) })}\n\n`);
    return result.probes.every((p) => p.ok) ? 0 : 1;
  }
  if (!target) throw new Error(`"${cmd}" needs a target, e.g. dualstack-mcp ${cmd} example.com`);
  const j = job(cmd, target, values);
  const result = await j.run(cfg);

  const tty = "isTTY" in out && !!(out as NodeJS.WriteStream).isTTY;
  const color = !values["no-color"] && !values.json && !process.env.NO_COLOR && (tty || !!process.env.FORCE_COLOR);
  out.write(values.json ? `${JSON.stringify(result, null, 2)}\n` : `\n${renderMarkdown(j.format(result as never), { color, width: Math.min(110, (out as NodeJS.WriteStream).columns || 100) })}\n\n`);

  if (values["fail-under"] !== undefined) {
    if (!j.score) throw new Error("--fail-under works with audit, headers and email.");
    if (j.score(result as never) < minScore(values["fail-under"])) return 2;
  }
  return 0;
}
