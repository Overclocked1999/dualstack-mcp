import { normaliseHost, TargetError, type Config } from "../guard.js";
import { makeResolver, type DnsApi } from "./dns.js";

export type Check = { name: string; status: "pass" | "warn" | "fail" | "info"; message: string; value?: string };

export type EmailResult = {
  domain: string;
  mx: { priority: number; exchange: string }[];
  spf: string | null;
  dmarc: string | null;
  checks: Check[];
  score: number;
  grade: string;
};

const DEFAULT_DKIM_SELECTORS = ["default", "google", "selector1", "selector2", "k1", "s1", "dkim", "mail"];

async function txt(api: DnsApi, name: string): Promise<string[]> {
  try {
    return (await api.resolveTxt(name)).map((c) => c.join(""));
  } catch (err) {
    const code = (err as NodeJS.ErrnoException).code;
    if (code === "ENODATA" || code === "ENOTFOUND") return [];
    throw err;
  }
}

/** Parses SPF and counts DNS-querying mechanisms (RFC 7208 allows at most 10). */
export function analyseSpf(record: string): { all: string | null; lookups: number; problems: string[] } {
  const terms = record.trim().split(/\s+/).slice(1);
  let lookups = 0;
  let all: string | null = null;
  const problems: string[] = [];
  for (const t of terms) {
    const m = /^([+\-~?]?)(all|include|a|mx|ptr|exists|redirect|ip4|ip6|exp)\b/i.exec(t);
    if (!m) continue;
    const mech = m[2]!.toLowerCase();
    if (["include", "a", "mx", "ptr", "exists", "redirect"].includes(mech)) lookups++;
    if (mech === "ptr") problems.push("Uses the deprecated `ptr` mechanism.");
    if (mech === "all") all = `${m[1] || "+"}all`;
  }
  if (lookups > 10) problems.push(`Needs ${lookups} DNS lookups; the limit is 10, so receivers will treat SPF as broken (permerror).`);
  return { all, lookups, problems };
}

export function parseTags(record: string): Record<string, string> {
  const out: Record<string, string> = {};
  for (const part of record.split(";")) {
    const [k, ...v] = part.split("=");
    if (k && v.length) out[k.trim().toLowerCase()] = v.join("=").trim();
  }
  return out;
}

export async function emailSecurity(
  input: { domain: string; dkimSelectors?: string[]; resolver?: string },
  cfg: Config,
  api: DnsApi = makeResolver(input.resolver ?? "system", cfg),
): Promise<EmailResult> {
  const domain = normaliseHost(input.domain);
  const checks: Check[] = [];
  let score = 100;
  const add = (c: Check, penalty = 0) => {
    checks.push(c);
    score -= penalty;
  };

  // MX, and a guard against reporting "no SPF/DMARC" for a domain that doesn't exist at all.
  let nx = 0;
  const notFound = (e: unknown) => {
    if ((e as NodeJS.ErrnoException).code === "ENOTFOUND") nx++;
    return [] as never[];
  };
  const mx: EmailResult["mx"] = await api
    .resolveMx(domain)
    .then((list) => list.sort((a, b) => a.priority - b.priority))
    .catch(notFound);
  const apexTxt = await api
    .resolveTxt(domain)
    .then((r) => r.map((c) => c.join("")))
    .catch(notFound);
  if (nx === 2) throw new TargetError(`${domain} was not found in DNS (NXDOMAIN), so there is no email setup to check.`);
  const nullMx = mx.length === 1 && (mx[0]!.exchange === "" || mx[0]!.exchange === ".");
  if (nullMx) add({ name: "MX", status: "info", message: "Null MX: this domain declares that it receives no email." });
  else if (mx.length) add({ name: "MX", status: "pass", message: `${mx.length} mail server${mx.length > 1 ? "s" : ""}: ${mx.map((m) => m.exchange).join(", ")}.` });
  else add({ name: "MX", status: "info", message: "No MX records: the domain does not receive email." });

  // SPF
  const spfRecords = apexTxt.filter((r) => /^v=spf1(\s|$)/i.test(r));
  const spf = spfRecords[0] ?? null;
  if (spfRecords.length > 1) add({ name: "SPF", status: "fail", message: "More than one SPF record. Receivers treat this as an error; merge them into one.", value: spfRecords.join(" | ") }, 25);
  else if (!spf) add({ name: "SPF", status: "fail", message: "No SPF record. Anyone can send mail claiming to be this domain. Add `v=spf1 -all` if it never sends mail.", value: undefined }, 25);
  else {
    const a = analyseSpf(spf);
    if (a.all === "+all" || a.all === "?all") add({ name: "SPF", status: "fail", value: spf, message: `Ends in ${a.all}, which lets any server send as this domain.` }, 20);
    else if (!a.all && !/redirect=/i.test(spf)) add({ name: "SPF", status: "warn", value: spf, message: "Has no `all` mechanism, so unlisted servers are neutral. End it with `-all` or `~all`." }, 8);
    else add({ name: "SPF", status: "pass", value: spf, message: `Present, ends in ${a.all ?? "redirect"}, ${a.lookups} DNS lookup${a.lookups === 1 ? "" : "s"}.` });
    for (const p of a.problems) add({ name: "SPF", status: "warn", message: p }, 8);
  }

  // DMARC
  const dmarcRecords = (await txt(api, `_dmarc.${domain}`)).filter((r) => /^v=DMARC1/i.test(r));
  const dmarc = dmarcRecords[0] ?? null;
  if (!dmarc) add({ name: "DMARC", status: "fail", message: "No DMARC record. Spoofed mail is not rejected and you get no reports. Start with `v=DMARC1; p=none; rua=mailto:dmarc@yourdomain`." }, 25);
  else {
    const t = parseTags(dmarc);
    const p = (t.p ?? "").toLowerCase();
    const pct = Number(t.pct ?? 100);
    if (p === "reject" || p === "quarantine") add({ name: "DMARC", status: pct < 100 ? "warn" : "pass", value: dmarc, message: `Policy ${p}${pct < 100 ? ` for only ${pct}% of mail` : ""}.` }, pct < 100 ? 5 : 0);
    else add({ name: "DMARC", status: "warn", value: dmarc, message: "Policy is `none`: spoofed mail is reported but still delivered. Move to quarantine or reject once reports look clean." }, 10);
    if (!t.rua) add({ name: "DMARC", status: "warn", message: "No `rua` reporting address, so you never see who sends as your domain." }, 3);
  }

  // MTA-STS and TLS-RPT (only meaningful when the domain receives mail)
  if (mx.length && !nullMx) {
    const sts = (await txt(api, `_mta-sts.${domain}`)).find((r) => /^v=STSv1/i.test(r));
    add({ name: "MTA-STS", status: sts ? "pass" : "info", value: sts, message: sts ? "Published: senders must use TLS to reach your mail servers." : "Not published (optional; forces TLS for incoming mail)." });
    const rpt = (await txt(api, `_smtp._tls.${domain}`)).find((r) => /^v=TLSRPTv1/i.test(r));
    add({ name: "TLS-RPT", status: rpt ? "pass" : "info", value: rpt, message: rpt ? "Published: you receive reports about TLS failures." : "Not published (optional; reports TLS delivery failures)." });
  }

  // DKIM: selectors can't be listed via DNS, so probe the common ones (or the user's).
  const selectors = input.dkimSelectors?.length ? input.dkimSelectors : DEFAULT_DKIM_SELECTORS;
  const found: string[] = [];
  await Promise.all(
    selectors.slice(0, 15).map(async (s) => {
      const recs = await txt(api, `${s}._domainkey.${domain}`).catch(() => []);
      if (recs.some((r) => /v=DKIM1|k=|p=/i.test(r))) found.push(s);
    }),
  );
  if (found.length) add({ name: "DKIM", status: "pass", message: `Key found for selector${found.length > 1 ? "s" : ""} ${found.sort().join(", ")}.` });
  else add({ name: "DKIM", status: "info", message: `No key at the common selectors (${selectors.slice(0, 15).join(", ")}). Pass your provider's selector to check it.` });

  // BIMI (informational)
  const bimi = (await txt(api, `default._bimi.${domain}`)).find((r) => /^v=BIMI1/i.test(r));
  if (bimi) add({ name: "BIMI", status: "pass", value: bimi, message: "Published: supporting inboxes show your logo." });

  score = Math.max(0, score);
  const grade = score >= 95 ? "A+" : score >= 85 ? "A" : score >= 70 ? "B" : score >= 55 ? "C" : score >= 40 ? "D" : "F";
  return { domain, mx, spf, dmarc, checks, score, grade };
}

const ICON = { pass: "✅", warn: "⚠️", fail: "❌", info: "ℹ️" } as const;

export function formatEmail(r: EmailResult): string {
  const lines = [`## Email security for ${r.domain}`, "", `**Grade ${r.grade}** (${r.score}/100)`, "", "| | Check | Finding |", "|---|---|---|"];
  for (const s of ["fail", "warn", "pass", "info"] as const) {
    for (const c of r.checks.filter((x) => x.status === s)) lines.push(`| ${ICON[s]} | ${c.name} | ${c.message.replace(/\|/g, "\\|")} |`);
  }
  if (r.spf) lines.push("", `SPF: \`${r.spf}\``);
  if (r.dmarc) lines.push(`DMARC: \`${r.dmarc}\``);
  return lines.join("\n");
}
