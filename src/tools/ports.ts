import { nonPublicReason, resolveTarget, type Config, type ResolvedTarget } from "../guard.js";
import { pool, tcpConnect, type ConnectResult } from "../net.js";

export const MAX_PORTS = 25;

export const SERVICES: Record<number, string> = {
  21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS", 80: "HTTP", 110: "POP3", 143: "IMAP", 443: "HTTPS", 445: "SMB",
  465: "SMTPS", 587: "SMTP submission", 853: "DNS over TLS", 993: "IMAPS", 995: "POP3S", 1433: "MS SQL", 1521: "Oracle", 2375: "Docker API (unencrypted)",
  3306: "MySQL", 3389: "RDP", 5432: "PostgreSQL", 5900: "VNC", 6379: "Redis", 8080: "HTTP alt", 8443: "HTTPS alt", 9200: "Elasticsearch", 11211: "Memcached", 27017: "MongoDB",
};

/** Services that should almost never be reachable from the internet. */
const RISKY = new Set([23, 445, 1433, 1521, 2375, 3306, 3389, 5432, 5900, 6379, 9200, 11211, 27017]);

export const DEFAULT_PORTS = [22, 80, 443, 3389, 5432, 3306, 6379, 27017];

export type PortResult = { port: number; service: string | null; state: "open" | "closed" | "filtered" | "unreachable" | "error"; ms: number; risky: boolean };
export type PortsResult = { host: string; address: string; results: PortResult[]; warnings: string[] };

export async function portCheck(
  input: { host: string; ports?: number[] },
  cfg: Config,
  resolve: (h: string, c: Config) => Promise<ResolvedTarget> = resolveTarget,
): Promise<PortsResult> {
  const ports = [...new Set(input.ports?.length ? input.ports : DEFAULT_PORTS)];
  if (ports.length > MAX_PORTS) throw new Error(`At most ${MAX_PORTS} ports per check (got ${ports.length}). This is a reachability check, not a port scanner.`);
  for (const p of ports) if (!Number.isInteger(p) || p < 1 || p > 65535) throw new Error(`Invalid port: ${p}`);

  const target = await resolve(input.host, cfg);
  const addr = target.addresses.find((a) => a.family === 4) ?? target.addresses[0]!;

  const results = await pool(ports, 8, async (port): Promise<PortResult> => {
    const r: ConnectResult = await tcpConnect(addr.address, port, Math.min(cfg.timeoutMs, 3000));
    const state = r.ok ? "open" : r.state;
    return { port, service: SERVICES[port] ?? null, state, ms: r.ms, risky: r.ok && RISKY.has(port) };
  });

  const exposure = nonPublicReason(addr.address) ? "is open; if this host is reachable from the internet, close it" : "is open to the internet";
  const warnings = results
    .filter((r) => r.risky)
    .map((r) => `Port ${r.port} (${r.service}) ${exposure}. ${r.port === 3389 || r.port === 5900 ? "Remote desktop services are a top ransomware entry point; put them behind a VPN." : "Databases and caches should only listen on private networks."}`);
  return { host: target.host, address: addr.address, results: results.sort((a, b) => a.port - b.port), warnings };
}

const STATE: Record<PortResult["state"], string> = { open: "🟢 open", closed: "⚪ closed", filtered: "🟡 filtered (no answer)", unreachable: "🔴 unreachable", error: "🔴 error" };

export function formatPorts(r: PortsResult): string {
  const lines = [`## Ports on ${r.host} (${r.address})`, "", "| Port | Service | State | Time |", "|---|---|---|---|"];
  for (const x of r.results) lines.push(`| ${x.port} | ${x.service ?? ""} | ${STATE[x.state]}${x.risky ? " ⚠️" : ""} | ${x.ms} ms |`);
  if (r.warnings.length) lines.push("", ...r.warnings.map((w) => `- ⚠️ ${w}`));
  return lines.join("\n");
}
