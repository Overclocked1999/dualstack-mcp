import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { z } from "zod";
import type { Config } from "./guard.js";
import { VERSION } from "./version.js";
import { dnsLookup, formatDns, RECORD_TYPES, RESOLVERS } from "./tools/dns.js";
import { dualstackCheck, formatDualstack } from "./tools/dualstack.js";
import { formatTls, tlsInspect } from "./tools/tls.js";
import { formatHeaders, headersAudit } from "./tools/headers.js";
import { formatPorts, MAX_PORTS, portCheck } from "./tools/ports.js";
import { emailSecurity, formatEmail } from "./tools/email.js";
import { formatAudit, siteAudit } from "./tools/audit.js";
import { formatProbes, parseProbes, probeStatus, type Fetcher, type ProbeMap } from "./tools/probe.js";

type ToolResult = { content: { type: "text"; text: string }[]; structuredContent?: Record<string, unknown>; isError?: boolean };

/** Runs a tool body and turns any thrown error into a readable MCP error result. */
async function run<T extends object>(fn: () => Promise<T>, format: (r: T) => string): Promise<ToolResult> {
  try {
    const result = await fn();
    return { content: [{ type: "text", text: format(result) }], structuredContent: result as Record<string, unknown> };
  } catch (err) {
    return { content: [{ type: "text", text: `Error: ${(err as Error).message}` }], isError: true };
  }
}

const READ_ONLY = { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: true } as const;
const host = z.string().min(1).max(300).describe("Hostname, IP address or URL, e.g. example.com");
const port = z.number().int().min(1).max(65535);

/** Probes from DUALSTACK_PROBES; a bad value becomes an error the tool reports, not a crash. */
function probesFromEnv(): ProbeMap | Error {
  try {
    return parseProbes(process.env.DUALSTACK_PROBES);
  } catch (err) {
    return err as Error;
  }
}

export function createServer(cfg: Config, probes: ProbeMap | Error = probesFromEnv(), fetcher?: Fetcher): McpServer {
  const server = new McpServer(
    { name: "dualstack-mcp", version: VERSION },
    {
      instructions:
        "Network and web security diagnostics. For a general 'check my site' request, start with site_audit. Use dualstack_check for IPv4/IPv6 reachability, dns_lookup for records, tls_inspect for certificates, " +
        "http_headers_audit for security headers and port_check for a short list of TCP ports. Only public internet hosts are checked unless the user enabled private targets.",
    },
  );

  server.registerTool(
    "dns_lookup",
    {
      title: "DNS lookup",
      description: "Look up DNS records for a domain (A, AAAA, CNAME, MX, TXT, NS, SOA, CAA, SRV), or the PTR record for an IP address. Optionally query a public resolver instead of the system one.",
      inputSchema: {
        name: host.describe("Domain name or IP address"),
        types: z.array(z.enum(RECORD_TYPES)).max(9).optional().describe("Record types to query. Defaults to A, AAAA, CNAME, MX, TXT, NS, CAA."),
        resolver: z.string().max(60).optional().describe(`Resolver: ${Object.keys(RESOLVERS).join(", ")} (default system), or a DNS server IP such as 9.9.9.9 or 203.0.113.53:5353`),
      },
      annotations: { title: "DNS lookup", ...READ_ONLY },
    },
    (args) => run(() => dnsLookup(args, cfg), formatDns),
  );

  server.registerTool(
    "dualstack_check",
    {
      title: "IPv4 / IPv6 reachability",
      description: "Check whether a host is reachable over both IPv4 and IPv6: resolves A and AAAA records and opens a TCP connection to each address on a port (default 443). Reports dual-stack, IPv4-only, IPv6-only or broken IPv6.",
      inputSchema: { host, port: port.optional().describe("TCP port, default 443") },
      annotations: { title: "IPv4 / IPv6 reachability", ...READ_ONLY },
    },
    (args) => run(() => dualstackCheck(args, cfg), formatDualstack),
  );

  server.registerTool(
    "tls_inspect",
    {
      title: "TLS certificate inspection",
      description: "Inspect a server's TLS certificate and connection: trust, hostname coverage, expiry, issuer, chain, key, protocol, cipher and ALPN. Flags expired, soon-expiring, untrusted or mismatched certificates.",
      inputSchema: { host, port: port.optional().describe("TCP port, default 443") },
      annotations: { title: "TLS certificate inspection", ...READ_ONLY },
    },
    (args) => run(() => tlsInspect(args, cfg), formatTls),
  );

  server.registerTool(
    "http_headers_audit",
    {
      title: "Security headers audit",
      description: "Fetch a URL (following up to 5 redirects) and grade its HTTP security headers A+ to F: HSTS, CSP, X-Frame-Options, X-Content-Type-Options, Referrer-Policy, Permissions-Policy, cookie flags, version leaks and HTTP→HTTPS redirect.",
      inputSchema: { url: z.string().min(1).max(2000).describe("URL or hostname; https:// is assumed if no scheme is given. Start with http:// to also test the HTTPS redirect.") },
      annotations: { title: "Security headers audit", ...READ_ONLY },
    },
    (args) => run(() => headersAudit(args, cfg), formatHeaders),
  );

  server.registerTool(
    "port_check",
    {
      title: "TCP port check",
      description: `Check whether specific TCP ports accept connections on a host (at most ${MAX_PORTS}). Flags databases, caches and remote-desktop services exposed to the internet. Only check hosts you own or are authorised to test.`,
      inputSchema: {
        host,
        ports: z.array(port).min(1).max(MAX_PORTS).optional().describe("Ports to check. Defaults to 22, 80, 443, 3306, 3389, 5432, 6379, 27017."),
      },
      annotations: { title: "TCP port check", ...READ_ONLY },
    },
    (args) => run(() => portCheck(args, cfg), formatPorts),
  );

  server.registerTool(
    "email_security",
    {
      title: "Email security check",
      description: "Check a domain's email authentication and anti-spoofing setup: MX, SPF (including the 10-lookup limit), DMARC policy and reporting, MTA-STS, TLS-RPT, DKIM keys at common or given selectors, and BIMI. Grades A+ to F with fixes.",
      inputSchema: {
        domain: host.describe("Domain, e.g. example.com"),
        resolver: z.string().max(60).optional().describe("Resolver name or DNS server IP, as for dns_lookup"),
        dkimSelectors: z.array(z.string().regex(/^[a-z0-9._-]{1,63}$/i)).max(15).optional().describe("DKIM selectors to check, e.g. ['google'] or ['selector1','selector2']. Common ones are tried by default."),
      },
      annotations: { title: "Email security check", ...READ_ONLY },
    },
    (args) => run(() => emailSecurity(args, cfg), formatEmail),
  );

  server.registerTool(
    "site_audit",
    {
      title: "Full site audit",
      description: "One-call health and security audit of a website: IPv4/IPv6 reachability, TLS certificate, security headers (with HTTP→HTTPS redirect), email security of the domain and CAA records. Returns an overall grade and a prioritised list of fixes. Best first tool for 'check my site'.",
      inputSchema: { host },
      annotations: { title: "Full site audit", ...READ_ONLY },
    },
    (args) => run(() => siteAudit(args, cfg), formatAudit),
  );

  // Only offered when the user has configured probes, so other users don't see a tool they can't use.
  if (probes instanceof Error || probes.size) {
    const names = probes instanceof Error ? [] : [...probes.keys()];
    server.registerTool(
      "probe_status",
      {
        title: "Home network probe status",
        description:
          "Live IPv4/IPv6 reachability measured from inside the user's own network by their dualstack-probe devices (ESP32). " +
          "Use it for questions like 'is IPv6 working at home?' or 'can my network reach X over IPv6?'. " +
          (names.length ? `Configured probes: ${names.join(", ")}.` : ""),
        inputSchema: { name: z.string().max(32).optional().describe("Probe name; omit to read all configured probes") },
        annotations: { title: "Home network probe status", readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
      },
      (args) =>
        run(() => {
          if (probes instanceof Error) throw probes;
          return probeStatus(args, cfg, probes, fetcher);
        }, formatProbes),
    );
  }

  const userText = (text: string) => ({ messages: [{ role: "user" as const, content: { type: "text" as const, text } }] });

  server.registerPrompt(
    "audit-site",
    {
      title: "Audit my website",
      description: "Run a full audit of a website and explain the results in plain English, most important fix first.",
      argsSchema: { host: z.string().describe("Website, e.g. example.com") },
    },
    ({ host: h }) =>
      userText(
        `Run site_audit on ${h}. Then explain the results for someone who owns the site but isn't a security expert: ` +
          "start with the overall grade, then go through the fixes in order of importance, and for each one say what the risk is and exactly what to change " +
          "(the header, DNS record or server setting). Use the detailed tools (tls_inspect, http_headers_audit, email_security, dualstack_check) if a finding needs more detail.",
      ),
  );

  server.registerPrompt(
    "check-email-setup",
    {
      title: "Check my email setup",
      description: "Check a domain's SPF, DMARC and DKIM and write the exact DNS records needed to fix any problems.",
      argsSchema: {
        domain: z.string().describe("Mail domain, e.g. example.com"),
        provider: z.string().optional().describe("Email provider, e.g. Google Workspace or Microsoft 365, to check its DKIM selector"),
      },
    },
    ({ domain, provider }) =>
      userText(
        `Run email_security on ${domain}${provider ? ` (the domain uses ${provider}; pass that provider's DKIM selectors)` : ""}. ` +
          "For every problem, give the exact DNS record to add or change (type, name and value) in a table, and explain what spoofing or deliverability problem it fixes. " +
          "If DMARC is p=none, give a safe rollout plan towards p=reject.",
      ),
  );

  server.registerPrompt(
    "ipv6-readiness",
    {
      title: "IPv6 readiness",
      description: "Check whether a list of hosts works for IPv6-only users, and summarise what is missing.",
      argsSchema: { hosts: z.string().describe("Comma-separated hosts, e.g. example.com, api.example.com, cdn.example.com") },
    },
    ({ hosts }) =>
      userText(
        `Run dualstack_check on each of these hosts: ${hosts}. Summarise them in one table (host, verdict, IPv4, IPv6), ` +
          "then explain which ones IPv6-only users (common on mobile networks) cannot reach and what to add (AAAA records, listener config, CDN setting).",
      ),
  );

  return server;
}
