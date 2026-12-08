/**
 * Target safety checks.
 *
 * An MCP server runs on the user's machine and does what an AI model asks.
 * A model can be steered by a malicious web page or file (prompt injection)
 * into probing the user's own network: the router admin page, a NAS, cloud
 * metadata at 169.254.169.254. So by default every target must resolve only to
 * public internet addresses. Set DUALSTACK_ALLOW_PRIVATE=1 to lift this for
 * your own lab.
 */

import { isIP } from "node:net";
import { lookup } from "node:dns/promises";

export class TargetError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "TargetError";
  }
}

export type Config = {
  allowPrivate: boolean;
  timeoutMs: number;
};

export function configFromEnv(env: NodeJS.ProcessEnv = process.env): Config {
  const timeout = Number.parseInt(env.DUALSTACK_TIMEOUT_MS ?? "", 10);
  return {
    allowPrivate: /^(1|true|yes)$/i.test(env.DUALSTACK_ALLOW_PRIVATE ?? ""),
    timeoutMs: Number.isFinite(timeout) && timeout >= 500 && timeout <= 60_000 ? timeout : 5000,
  };
}

const HOSTNAME = /^(?=.{1,253}$)(?:(?!-)[a-z0-9_-]{1,63}(?<!-)\.)*(?!-)[a-z0-9_-]{1,63}(?<!-)\.?$/i;

/** Accepts "example.com", "https://example.com/x", "[2001:db8::1]", "1.2.3.4". Returns a bare host. */
export function normaliseHost(input: string): string {
  let s = input.trim();
  if (!s) throw new TargetError("Host is empty.");
  if (/^[a-z][a-z0-9+.-]*:\/\//i.test(s)) {
    try {
      s = new URL(s).hostname;
    } catch {
      throw new TargetError(`"${input}" is not a valid URL.`);
    }
  }
  if (s.startsWith("[") && s.endsWith("]")) s = s.slice(1, -1);
  // host:port (but not a bare IPv6 address)
  if (!isIP(s) && /^[^:]+:\d+$/.test(s)) s = s.split(":")[0]!;
  s = s.toLowerCase().replace(/\.$/, "");
  if (isIP(s)) return s;
  if (!HOSTNAME.test(s)) throw new TargetError(`"${input}" is not a valid hostname.`);
  return s;
}

function ipv4ToInt(ip: string): number {
  return ip.split(".").reduce((acc, o) => (acc << 8) + Number(o), 0) >>> 0;
}

const V4_BLOCKS: [string, number, string][] = [
  ["0.0.0.0", 8, "unspecified/this network"],
  ["10.0.0.0", 8, "private (RFC 1918)"],
  ["100.64.0.0", 10, "carrier-grade NAT"],
  ["127.0.0.0", 8, "loopback"],
  ["169.254.0.0", 16, "link-local / cloud metadata"],
  ["172.16.0.0", 12, "private (RFC 1918)"],
  ["192.0.0.0", 24, "IETF protocol assignments"],
  ["192.0.2.0", 24, "documentation"],
  ["192.168.0.0", 16, "private (RFC 1918)"],
  ["198.18.0.0", 15, "benchmarking"],
  ["198.51.100.0", 24, "documentation"],
  ["203.0.113.0", 24, "documentation"],
  ["224.0.0.0", 4, "multicast"],
  ["240.0.0.0", 4, "reserved"],
];

function expandV6(ip: string): number[] {
  let addr = ip.split("%")[0]!.toLowerCase();
  // IPv4-mapped/embedded tail
  const v4 = /(\d+\.\d+\.\d+\.\d+)$/.exec(addr);
  if (v4) {
    const n = ipv4ToInt(v4[1]!);
    addr = addr.replace(v4[1]!, `${(n >>> 16).toString(16)}:${(n & 0xffff).toString(16)}`);
  }
  const [head, tail] = addr.split("::") as [string, string | undefined];
  const h = head ? head.split(":") : [];
  const t = tail !== undefined && tail ? tail.split(":") : [];
  const fill = tail !== undefined ? Array(8 - h.length - t.length).fill("0") : [];
  return [...h, ...fill, ...t].map((x) => Number.parseInt(x || "0", 16));
}

/** Returns why an address is non-public, or null if it is a public address. */
export function nonPublicReason(ip: string): string | null {
  const v = isIP(ip);
  if (v === 4) {
    const n = ipv4ToInt(ip);
    for (const [base, bits, why] of V4_BLOCKS) {
      const mask = bits === 0 ? 0 : (~0 << (32 - bits)) >>> 0;
      if ((n & mask) === (ipv4ToInt(base) & mask)) return why;
    }
    return null;
  }
  if (v === 6) {
    const w = expandV6(ip);
    if (w.every((x) => x === 0)) return "unspecified";
    if (w.slice(0, 7).every((x) => x === 0) && w[7] === 1) return "loopback";
    // IPv4-mapped ::ffff:a.b.c.d
    if (w.slice(0, 5).every((x) => x === 0) && w[5] === 0xffff) {
      const v4 = `${w[6]! >> 8}.${w[6]! & 255}.${w[7]! >> 8}.${w[7]! & 255}`;
      return nonPublicReason(v4);
    }
    const first = w[0]!;
    if ((first & 0xfe00) === 0xfc00) return "unique local (private)";
    if ((first & 0xffc0) === 0xfe80) return "link-local";
    if ((first & 0xff00) === 0xff00) return "multicast";
    if (first === 0x2001 && w[1] === 0x0db8) return "documentation";
    if (first === 0x0064 && w[1] === 0xff9b) return null; // NAT64 well-known prefix maps public v4
    return null;
  }
  return "not an IP address";
}

export type ResolvedTarget = { host: string; addresses: { address: string; family: 4 | 6 }[] };

/** Resolves a host and enforces the public-address policy on every result. */
export async function resolveTarget(
  input: string,
  cfg: Config,
  resolver: (host: string) => Promise<{ address: string; family: number }[]> = (h) => lookup(h, { all: true, verbatim: true }),
): Promise<ResolvedTarget> {
  const host = normaliseHost(input);
  let addresses: { address: string; family: 4 | 6 }[];
  if (isIP(host)) {
    addresses = [{ address: host, family: isIP(host) as 4 | 6 }];
  } else {
    try {
      const res = await resolver(host);
      addresses = res.filter((a) => a.family === 4 || a.family === 6).map((a) => ({ address: a.address, family: a.family as 4 | 6 }));
    } catch (err) {
      const code = (err as NodeJS.ErrnoException).code;
      throw new TargetError(code === "ENOTFOUND" ? `${host} does not resolve (no such domain).` : `Could not resolve ${host}: ${code ?? (err as Error).message}`);
    }
  }
  if (!addresses.length) throw new TargetError(`${host} has no IPv4 or IPv6 addresses.`);
  assertPublic(host, addresses.map((a) => a.address), cfg);
  return { host, addresses };
}

export function assertPublic(host: string, ips: string[], cfg: Config) {
  if (cfg.allowPrivate) return;
  for (const ip of ips) {
    const why = nonPublicReason(ip);
    if (why) {
      throw new TargetError(
        `Refusing to probe ${host}${host === ip ? "" : ` (${ip})`}: ${why} address. ` +
          "dualstack-mcp only checks public internet hosts by default. To check your own network, set DUALSTACK_ALLOW_PRIVATE=1.",
      );
    }
  }
}
