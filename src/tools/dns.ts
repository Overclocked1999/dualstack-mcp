import { Resolver } from "node:dns/promises";
import { isIP } from "node:net";
import { assertPublic, normaliseHost, TargetError, type Config } from "../guard.js";

export const RECORD_TYPES = ["A", "AAAA", "CNAME", "MX", "TXT", "NS", "SOA", "CAA", "SRV"] as const;
export type RecordType = (typeof RECORD_TYPES)[number];

export const RESOLVERS = {
  system: [] as string[],
  cloudflare: ["1.1.1.1", "2606:4700:4700::1111"],
  google: ["8.8.8.8", "2001:4860:4860::8888"],
  quad9: ["9.9.9.9", "2620:fe::fe"],
} as const;
export type ResolverName = keyof typeof RESOLVERS;
/** A named public resolver, or a specific server as "IP" or "IP:port" / "[IPv6]:port". */
export type ResolverChoice = ResolverName | (string & {});

export function parseResolver(choice: string, cfg: Config): string[] {
  if (choice in RESOLVERS) return [...RESOLVERS[choice as ResolverName]];
  const m = /^\[([0-9a-f:.]+)\](?::(\d+))?$|^([0-9.]+)(?::(\d+))?$|^([0-9a-f:]+)$/i.exec(choice.trim());
  const ip = m ? (m[1] ?? m[3] ?? m[5])! : "";
  const port = m ? Number(m[2] ?? m[4] ?? 53) : 0;
  if (!m || isIP(ip) === 0 || port < 1 || port > 65535) {
    throw new TargetError(`Unknown resolver "${choice}". Use ${Object.keys(RESOLVERS).join(", ")}, or a server IP such as 1.1.1.1 or 192.0.2.53:5353.`);
  }
  assertPublic(choice, [ip], cfg);
  return [isIP(ip) === 6 ? `[${ip}]:${port}` : `${ip}:${port}`];
}

/** The subset of node's Resolver we use, so tests can inject a fake. */
export type DnsApi = Pick<Resolver, "resolve4" | "resolve6" | "resolveCname" | "resolveMx" | "resolveTxt" | "resolveNs" | "resolveSoa" | "resolveCaa" | "resolveSrv" | "reverse">;

export function makeResolver(choice: ResolverChoice, cfg: Config): DnsApi {
  const r = new Resolver({ timeout: cfg.timeoutMs, tries: 2 });
  const servers = parseResolver(choice, cfg);
  if (servers.length) r.setServers(servers);
  return r;
}

export type DnsRecord = { type: string; value: string; ttl?: number; priority?: number };
export type DnsResult = {
  name: string;
  resolver: string;
  records: DnsRecord[];
  missing: string[];
  errors: { type: string; error: string }[];
};

const NO_DATA = new Set(["ENODATA", "ENOTFOUND", "ENOTIMP", "ESERVFAIL_NODATA"]);

async function query(api: DnsApi, name: string, type: RecordType): Promise<DnsRecord[]> {
  switch (type) {
    case "A":
      return (await api.resolve4(name, { ttl: true })).map((r) => ({ type, value: r.address, ttl: r.ttl }));
    case "AAAA":
      return (await api.resolve6(name, { ttl: true })).map((r) => ({ type, value: r.address, ttl: r.ttl }));
    case "CNAME":
      return (await api.resolveCname(name)).map((v) => ({ type, value: v }));
    case "MX":
      return (await api.resolveMx(name)).sort((a, b) => a.priority - b.priority).map((r) => ({ type, value: r.exchange, priority: r.priority }));
    case "TXT":
      return (await api.resolveTxt(name)).map((chunks) => ({ type, value: chunks.join("") }));
    case "NS":
      return (await api.resolveNs(name)).sort().map((v) => ({ type, value: v }));
    case "SOA": {
      const s = await api.resolveSoa(name);
      return [{ type, value: `${s.nsname} ${s.hostmaster} serial=${s.serial} refresh=${s.refresh} retry=${s.retry} expire=${s.expire} minttl=${s.minttl}` }];
    }
    case "CAA":
      return (await api.resolveCaa(name)).map((r) => {
        // Some Node versions add `type: "CAA"` to each record; it is not a CAA tag.
        const tag = Object.keys(r).find((k) => k !== "critical" && k !== "type") ?? "issue";
        return { type, value: `${r.critical ? 128 : 0} ${tag} "${String((r as unknown as Record<string, unknown>)[tag])}"` };
      });
    case "SRV":
      return (await api.resolveSrv(name)).map((r) => ({ type, value: `${r.name}:${r.port}`, priority: r.priority }));
  }
}

export async function dnsLookup(
  input: { name: string; types?: RecordType[]; resolver?: ResolverChoice },
  cfg: Config,
  api: DnsApi = makeResolver(input.resolver ?? "system", cfg),
): Promise<DnsResult & { ptr?: string[] }> {
  const name = normaliseHost(input.name);
  const resolver = input.resolver ?? "system";

  if (isIP(name)) {
    try {
      const ptr = await api.reverse(name);
      return { name, resolver, records: ptr.map((v) => ({ type: "PTR", value: v })), missing: [], errors: [], ptr };
    } catch (err) {
      const code = (err as NodeJS.ErrnoException).code ?? "ERROR";
      return { name, resolver, records: [], missing: NO_DATA.has(code) ? ["PTR"] : [], errors: NO_DATA.has(code) ? [] : [{ type: "PTR", error: code }] };
    }
  }

  const types = input.types?.length ? [...new Set(input.types)] : (["A", "AAAA", "CNAME", "MX", "TXT", "NS", "CAA"] as RecordType[]);
  const records: DnsRecord[] = [];
  const missing: string[] = [];
  const errors: { type: string; error: string }[] = [];

  await Promise.all(
    types.map(async (type) => {
      try {
        const r = await query(api, name, type);
        if (r.length) records.push(...r);
        else missing.push(type);
      } catch (err) {
        const code = (err as NodeJS.ErrnoException).code ?? "ERROR";
        if (NO_DATA.has(code)) missing.push(type);
        else errors.push({ type, error: code });
      }
    }),
  );

  const order = (t: string) => RECORD_TYPES.indexOf(t as RecordType);
  records.sort((a, b) => order(a.type) - order(b.type));
  missing.sort((a, b) => order(a) - order(b));
  return { name, resolver, records, missing, errors };
}

export function formatDns(r: DnsResult): string {
  const lines = [`## DNS records for ${r.name}`, `Resolver: ${r.resolver}`, ""];
  if (r.records.length) {
    lines.push("| Type | Value | TTL |", "|---|---|---|");
    for (const rec of r.records) {
      const v = rec.priority !== undefined ? `${rec.priority} ${rec.value}` : rec.value;
      lines.push(`| ${rec.type} | \`${v.replace(/\|/g, "\\|")}\` | ${rec.ttl ?? ""} |`);
    }
  } else {
    lines.push("No records found.");
  }
  if (r.missing.length) lines.push("", `No records: ${r.missing.join(", ")}`);
  if (r.errors.length) lines.push("", `Errors: ${r.errors.map((e) => `${e.type} (${e.error})`).join(", ")}`);
  return lines.join("\n");
}
