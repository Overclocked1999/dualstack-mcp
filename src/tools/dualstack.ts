import { isIP } from "node:net";
import { resolve6 } from "node:dns/promises";
import { assertPublic, resolveTarget, type Config, type ResolvedTarget } from "../guard.js";
import { pool, tcpConnect, type ConnectResult } from "../net.js";

export type Verdict = "dual-stack" | "ipv4-only" | "ipv6-only" | "ipv6-broken" | "ipv4-broken" | "unreachable";

export type DualstackResult = {
  host: string;
  port: number;
  ipv4: { address: string; result: ConnectResult }[];
  ipv6: { address: string; result: ConnectResult }[];
  verdict: Verdict;
  /** AAAA records exist, but this machine has no IPv6 route, so IPv6 could not be tested. */
  ipv6Untested: boolean;
  notes: string[];
};

/** AAAA records straight from DNS. The system lookup can hide them on machines without IPv6 (Windows does). */
const dnsAaaa = (host: string) => resolve6(host).catch(() => [] as string[]);

const MAX_PER_FAMILY = 4;

export async function dualstackCheck(
  input: { host: string; port?: number },
  cfg: Config,
  resolve: (h: string, c: Config) => Promise<ResolvedTarget> = resolveTarget,
  connect: typeof tcpConnect = tcpConnect,
  aaaa: (host: string) => Promise<string[]> = dnsAaaa,
): Promise<DualstackResult> {
  const port = input.port ?? 443;
  const target = await resolve(input.host, cfg);
  const v4 = target.addresses.filter((a) => a.family === 4).slice(0, MAX_PER_FAMILY);
  let v6 = target.addresses.filter((a) => a.family === 6).slice(0, MAX_PER_FAMILY);
  if (!v6.length && !isIP(target.host)) {
    const extra = (await aaaa(target.host)).slice(0, MAX_PER_FAMILY);
    assertPublic(target.host, extra, cfg);
    v6 = extra.map((address) => ({ address, family: 6 as const }));
  }

  const probe = (list: typeof v4) => pool(list, 4, async (a) => ({ address: a.address, result: await connect(a.address, port, cfg.timeoutMs) }));
  const [ipv4, ipv6] = await Promise.all([probe(v4), probe(v6)]);

  const ok4 = ipv4.some((x) => x.result.ok);
  const ok6 = ipv6.some((x) => x.result.ok);
  const notes: string[] = [];
  let verdict: Verdict;

  if (ok4 && ok6) verdict = "dual-stack";
  else if (ok4 && !ipv6.length) verdict = "ipv4-only";
  else if (ok6 && !ipv4.length) verdict = "ipv6-only";
  else if (ok4 && ipv6.length) verdict = "ipv6-broken";
  else if (ok6 && ipv4.length) verdict = "ipv4-broken";
  else verdict = "unreachable";

  const localNoV6 = ipv6.length > 0 && ipv6.every((x) => !x.result.ok && x.result.state === "unreachable");
  if (verdict === "ipv6-broken") {
    notes.push(
      localNoV6
        ? "The host publishes AAAA records, but this machine has no IPv6 route, so IPv6 could not be tested from here. Run the check from an IPv6-enabled network to be sure."
        : "The host publishes AAAA records but did not accept IPv6 connections. IPv6-only and Happy Eyeballs clients may see delays or failures.",
    );
  }
  if (verdict === "ipv4-only") notes.push("No AAAA records: the host is not reachable from IPv6-only networks (common on mobile carriers) without NAT64.");
  if (verdict === "ipv6-only") notes.push("No A records: IPv4-only clients cannot reach this host.");
  if (verdict === "unreachable") notes.push(`Nothing accepted a TCP connection on port ${port}.`);

  return { host: target.host, port, ipv4, ipv6, verdict, ipv6Untested: verdict === "ipv6-broken" && localNoV6, notes };
}

const LABEL: Record<Verdict, string> = {
  "dual-stack": "✅ Dual-stack: reachable over IPv4 and IPv6",
  "ipv4-only": "⚠️ IPv4 only",
  "ipv6-only": "⚠️ IPv6 only",
  "ipv6-broken": "❌ IPv6 published but not reachable",
  "ipv4-broken": "❌ IPv4 published but not reachable",
  unreachable: "❌ Unreachable",
};

function row(family: string, x: { address: string; result: ConnectResult }) {
  const r = x.result;
  return `| ${family} | \`${x.address}\` | ${r.ok ? "✅ connected" : `❌ ${r.state} (${r.error})`} | ${r.ms} ms |`;
}

export function formatDualstack(r: DualstackResult): string {
  const label = r.ipv6Untested ? "⚠️ IPv4 works; IPv6 is published but could not be tested from this machine" : LABEL[r.verdict];
  const lines = [`## ${r.host}:${r.port}`, "", `**${label}**`, "", "| Family | Address | Result | Time |", "|---|---|---|---|"];
  for (const x of r.ipv4) lines.push(row("IPv4", x));
  for (const x of r.ipv6) lines.push(row("IPv6", x));
  if (!r.ipv4.length) lines.push("| IPv4 | — | no A records | |");
  if (!r.ipv6.length) lines.push("| IPv6 | — | no AAAA records | |");
  if (r.notes.length) lines.push("", ...r.notes.map((n) => `- ${n}`));
  return lines.join("\n");
}
