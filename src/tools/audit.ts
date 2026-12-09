import { normaliseHost, type Config } from "../guard.js";
import { dnsLookup, makeResolver, type DnsApi } from "./dns.js";
import { dualstackCheck, type DualstackResult } from "./dualstack.js";
import { emailSecurity, type EmailResult } from "./email.js";
import { grade, headersAudit, type HeadersResult } from "./headers.js";
import { tlsInspect, type TlsResult } from "./tls.js";

type Part<T> = { ok: true; result: T } | { ok: false; error: string };

export type AuditResult = {
  host: string;
  score: number;
  grade: string;
  areas: { area: string; score: number; summary: string }[];
  fixes: string[];
  reachability: Part<DualstackResult>;
  tls: Part<TlsResult>;
  headers: Part<HeadersResult>;
  email: Part<EmailResult>;
  caa: Part<string[]>;
};

export type AuditDeps = {
  dualstack: typeof dualstackCheck;
  tls: typeof tlsInspect;
  headers: typeof headersAudit;
  email: (input: { domain: string; resolver?: string }, cfg: Config) => Promise<EmailResult>;
  caa: (name: string, cfg: Config, resolver?: string) => Promise<string[]>;
};

const wrap = async <T,>(p: Promise<T>): Promise<Part<T>> => {
  try {
    return { ok: true, result: await p };
  } catch (err) {
    return { ok: false, error: (err as Error).message };
  }
};

async function caaRecords(name: string, cfg: Config, resolver = "system", api: DnsApi = makeResolver(resolver, cfg)): Promise<string[]> {
  // CAA applies from the closest ancestor that has records, so walk up to the registrable part.
  const labels = name.split(".");
  for (let i = 0; i < labels.length - 1; i++) {
    const r = await dnsLookup({ name: labels.slice(i).join("."), types: ["CAA"] }, cfg, api);
    if (r.records.length) return r.records.map((x) => x.value);
  }
  return [];
}

const DEFAULT_DEPS: AuditDeps = {
  dualstack: dualstackCheck,
  tls: tlsInspect,
  headers: headersAudit,
  email: (i, c) => emailSecurity(i, c),
  caa: (n, c, r) => caaRecords(n, c, r),
};

const VERDICT_SCORE: Record<DualstackResult["verdict"], number> = { "dual-stack": 100, "ipv4-only": 60, "ipv6-only": 60, "ipv6-broken": 40, "ipv4-broken": 40, unreachable: 0 };

export async function siteAudit(input: { host: string; resolver?: string }, cfg: Config, deps: AuditDeps = DEFAULT_DEPS): Promise<AuditResult> {
  const host = normaliseHost(input.host);
  const mailDomain = host.replace(/^www\./, "");

  const [reachability, tls, headers, email, caa] = await Promise.all([
    wrap(deps.dualstack({ host }, cfg)),
    wrap(deps.tls({ host }, cfg)),
    wrap(deps.headers({ url: `http://${host}/` }, cfg)),
    wrap(deps.email({ domain: mailDomain, resolver: input.resolver }, cfg)),
    wrap(deps.caa(host, cfg, input.resolver)),
  ]);

  const areas: AuditResult["areas"] = [];
  const fixes: string[] = [];

  if (reachability.ok) {
    const r = reachability.result;
    if (r.ipv6Untested) {
      // Not the site's fault: AAAA is published, the machine running the check just has no IPv6.
      areas.push({ area: "IPv4/IPv6", score: 90, summary: "AAAA published; IPv6 untested (no IPv6 here)" });
    } else {
      areas.push({ area: "IPv4/IPv6", score: VERDICT_SCORE[r.verdict], summary: r.verdict });
      if (r.verdict !== "dual-stack") fixes.push(...r.notes);
    }
  } else areas.push({ area: "IPv4/IPv6", score: 0, summary: reachability.error });

  if (tls.ok) {
    const t = tls.result;
    const s = t.issues.length === 0 ? 100 : !t.trusted || t.certificate.daysRemaining < 0 || !t.hostnameMatches ? 0 : 70;
    areas.push({ area: "TLS", score: s, summary: t.issues.length ? t.issues[0]! : `${t.protocol}, valid ${t.certificate.daysRemaining} more days` });
    fixes.push(...t.issues);
  } else areas.push({ area: "TLS", score: 0, summary: tls.error });

  if (headers.ok) {
    const h = headers.result;
    areas.push({ area: "Security headers", score: h.score, summary: `grade ${h.grade}` });
    fixes.push(...h.findings.filter((f) => f.severity === "fail").map((f) => `${f.header}: ${f.message}`));
  } else areas.push({ area: "Security headers", score: 0, summary: headers.error });

  if (email.ok) {
    const e = email.result;
    areas.push({ area: "Email", score: e.score, summary: `grade ${e.grade}` });
    fixes.push(...e.checks.filter((c) => c.status === "fail").map((c) => `${c.name}: ${c.message}`));
  } else areas.push({ area: "Email", score: 0, summary: email.error });

  if (caa.ok) {
    areas.push({ area: "CAA", score: caa.result.length ? 100 : 80, summary: caa.result.length ? caa.result.join(", ") : "none (any CA may issue)" });
    if (!caa.result.length) fixes.push('CAA: no CAA records, so any certificate authority may issue certificates for this domain. Add e.g. `0 issue "letsencrypt.org"`.');
  } else areas.push({ area: "CAA", score: 80, summary: `lookup failed: ${caa.error}` });

  // Checks that could not run at all explain the score better than any fix, so list them first,
  // grouped when several failed for the same reason (e.g. the public-address guard).
  const failed = new Map<string, string[]>();
  for (const [area, part] of [["IPv4/IPv6", reachability], ["TLS", tls], ["Security headers", headers], ["Email", email]] as const) {
    if (!part.ok) failed.set(part.error, [...(failed.get(part.error) ?? []), area]);
  }
  fixes.unshift(...[...failed].map(([error, names]) => `Could not check ${names.join(", ")}: ${error}`));

  const weights: Record<string, number> = { "IPv4/IPv6": 1, TLS: 2, "Security headers": 2, Email: 1.5, CAA: 0.5 };
  const total = areas.reduce((a, x) => a + (weights[x.area] ?? 1), 0);
  const score = Math.round(areas.reduce((a, x) => a + x.score * (weights[x.area] ?? 1), 0) / total);

  return { host, score, grade: grade(score), areas, fixes: [...new Set(fixes)].slice(0, 10), reachability, tls, headers, email, caa };
}

export function formatAudit(r: AuditResult): string {
  const bar = (n: number) => "█".repeat(Math.round(n / 10)) + "░".repeat(10 - Math.round(n / 10));
  const lines = [`## Site audit: ${r.host}`, "", `**Overall grade ${r.grade}** (${r.score}/100)`, "", "| Area | Score | | Result |", "|---|---|---|---|"];
  for (const a of r.areas) lines.push(`| ${a.area} | ${a.score} | \`${bar(a.score)}\` | ${a.summary.replace(/\|/g, "\\|")} |`);
  if (r.fixes.length) lines.push("", "### Top fixes", "", ...r.fixes.map((f, i) => `${i + 1}. ${f}`));
  else lines.push("", "No problems found. 🎉");
  return lines.join("\n");
}
