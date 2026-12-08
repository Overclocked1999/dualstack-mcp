import type { IncomingHttpHeaders } from "node:http";
import type { Config } from "../guard.js";
import { fetchChain, type Hop } from "../http.js";

export type Severity = "pass" | "warn" | "fail" | "info";
export type Finding = { header: string; severity: Severity; message: string; value?: string };

export type HeadersResult = {
  url: string;
  finalUrl: string;
  status: number;
  redirects: { url: string; status: number }[];
  httpsRedirect: boolean | null;
  score: number;
  grade: string;
  findings: Finding[];
};

const get = (h: IncomingHttpHeaders, k: string) => {
  const v = h[k];
  return Array.isArray(v) ? v.join(", ") : v;
};

/** Scores a response's headers. Pure, so it is easy to test and to extend. */
export function auditHeaders(headers: IncomingHttpHeaders, isHttps: boolean): { findings: Finding[]; score: number } {
  const f: Finding[] = [];
  let score = 100;
  const penalise = (n: number, finding: Finding) => {
    score -= n;
    f.push(finding);
  };

  // Strict-Transport-Security
  const hsts = get(headers, "strict-transport-security");
  if (!isHttps) {
    f.push({ header: "Strict-Transport-Security", severity: "info", message: "Not applicable over plain HTTP." });
  } else if (!hsts) {
    penalise(20, { header: "Strict-Transport-Security", severity: "fail", message: "Missing. Browsers may be downgraded to HTTP on first visit. Add `max-age=31536000; includeSubDomains`." });
  } else {
    const maxAge = Number(/max-age=(\d+)/i.exec(hsts)?.[1] ?? 0);
    if (maxAge < 15_552_000) penalise(8, { header: "Strict-Transport-Security", severity: "warn", value: hsts, message: `max-age is ${maxAge}s; use at least 6 months (15552000).` });
    else f.push({ header: "Strict-Transport-Security", severity: "pass", value: hsts, message: `Enabled for ${Math.round(maxAge / 86400)} days${/includesubdomains/i.test(hsts) ? ", including subdomains" : ""}${/preload/i.test(hsts) ? ", preload" : ""}.` });
  }

  // Content-Security-Policy
  const csp = get(headers, "content-security-policy");
  const cspRo = get(headers, "content-security-policy-report-only");
  if (!csp) {
    penalise(20, { header: "Content-Security-Policy", severity: cspRo ? "warn" : "fail", message: cspRo ? "Only in report-only mode; it does not block anything yet." : "Missing. A CSP is the main defence against XSS." });
  } else {
    const weak: string[] = [];
    if (/script-src[^;]*'unsafe-inline'/i.test(csp) && !/'nonce-|'sha(256|384|512)-|'strict-dynamic'/i.test(csp)) weak.push("'unsafe-inline' scripts");
    if (/'unsafe-eval'/i.test(csp)) weak.push("'unsafe-eval'");
    if (/(default|script)-src[^;]*(\s|^)\*(\s|;|$)/i.test(csp)) weak.push("wildcard script source");
    if (weak.length) penalise(8, { header: "Content-Security-Policy", severity: "warn", value: csp, message: `Present but weakened by ${weak.join(", ")}.` });
    else f.push({ header: "Content-Security-Policy", severity: "pass", value: csp, message: "Present." });
  }

  // Clickjacking
  const xfo = get(headers, "x-frame-options");
  if (xfo || (csp && /frame-ancestors/i.test(csp))) f.push({ header: "X-Frame-Options", severity: "pass", value: xfo, message: xfo ? `Set to ${xfo}.` : "Covered by CSP frame-ancestors." });
  else penalise(10, { header: "X-Frame-Options", severity: "fail", message: "Missing (and no CSP frame-ancestors). The page can be framed for clickjacking." });

  // MIME sniffing
  const xcto = get(headers, "x-content-type-options");
  if (xcto?.toLowerCase() === "nosniff") f.push({ header: "X-Content-Type-Options", severity: "pass", value: xcto, message: "nosniff is set." });
  else penalise(10, { header: "X-Content-Type-Options", severity: "fail", message: "Missing. Set to `nosniff`." });

  // Referrer-Policy
  const rp = get(headers, "referrer-policy");
  if (!rp) penalise(5, { header: "Referrer-Policy", severity: "warn", message: "Missing. Browsers default to strict-origin-when-cross-origin, but set it explicitly." });
  else if (/unsafe-url|no-referrer-when-downgrade/i.test(rp)) penalise(5, { header: "Referrer-Policy", severity: "warn", value: rp, message: "Leaks full URLs to other sites." });
  else f.push({ header: "Referrer-Policy", severity: "pass", value: rp, message: `Set to ${rp}.` });

  // Permissions-Policy
  const pp = get(headers, "permissions-policy");
  if (!pp) penalise(5, { header: "Permissions-Policy", severity: "warn", message: "Missing. Restrict camera, microphone, geolocation and similar features." });
  else f.push({ header: "Permissions-Policy", severity: "pass", value: pp.length > 120 ? `${pp.slice(0, 120)}…` : pp, message: "Present." });

  // Cross-origin isolation (informational)
  const coop = get(headers, "cross-origin-opener-policy");
  f.push({ header: "Cross-Origin-Opener-Policy", severity: coop ? "pass" : "info", value: coop, message: coop ? `Set to ${coop}.` : "Not set (optional; protects against cross-window attacks)." });

  // Information leaks
  const server = get(headers, "server");
  if (server && /\d/.test(server)) penalise(5, { header: "Server", severity: "warn", value: server, message: "Reveals software version." });
  const powered = get(headers, "x-powered-by");
  if (powered) penalise(5, { header: "X-Powered-By", severity: "warn", value: powered, message: "Reveals the framework. Remove it." });

  // Cookies
  const cookies = headers["set-cookie"] ?? [];
  for (const c of cookies) {
    const cname = c.split("=")[0]!.trim();
    const missing: string[] = [];
    if (isHttps && !/;\s*secure/i.test(c)) missing.push("Secure");
    if (!/;\s*httponly/i.test(c)) missing.push("HttpOnly");
    if (!/;\s*samesite=/i.test(c)) missing.push("SameSite");
    if (missing.length) penalise(Math.min(10, 3 * missing.length), { header: "Set-Cookie", severity: "warn", value: cname, message: `Cookie \`${cname}\` lacks ${missing.join(", ")}.` });
  }

  return { findings: f, score: Math.max(0, score) };
}

export function grade(score: number): string {
  if (score >= 95) return "A+";
  if (score >= 85) return "A";
  if (score >= 70) return "B";
  if (score >= 55) return "C";
  if (score >= 40) return "D";
  if (score >= 25) return "E";
  return "F";
}

export async function headersAudit(input: { url: string }, cfg: Config, fetcher: (u: string, c: Config) => Promise<Hop[]> = fetchChain): Promise<HeadersResult> {
  const hops = await fetcher(input.url, cfg);
  const last = hops[hops.length - 1]!;
  const finalHttps = last.url.startsWith("https:");
  const { findings, score } = auditHeaders(last.headers, finalHttps);

  // HTTP/3 is advertised through Alt-Svc.
  const altSvc = String(last.headers["alt-svc"] ?? "");
  findings.push(
    /\bh3(-\d+)?=/.test(altSvc)
      ? { header: "HTTP/3", severity: "pass", value: altSvc, message: "Advertised via Alt-Svc." }
      : { header: "HTTP/3", severity: "info", message: "Not advertised (optional; faster on lossy mobile networks)." },
  );

  // security.txt (RFC 9116) tells researchers how to report vulnerabilities.
  findings.push(await securityTxt(last.url, cfg, fetcher));

  // Does plain HTTP redirect to HTTPS? Only answerable when the chain started on http://.
  let httpsRedirect: boolean | null = null;
  if (hops[0]!.url.startsWith("http:")) httpsRedirect = hops.some((h) => h.url.startsWith("https:"));
  let s = score;
  if (httpsRedirect === false) {
    s = Math.max(0, s - 15);
    findings.unshift({ header: "HTTPS redirect", severity: "fail", message: "Plain HTTP does not redirect to HTTPS." });
  } else if (!finalHttps) {
    s = Math.max(0, s - 25);
    findings.unshift({ header: "HTTPS", severity: "fail", message: "The page is served over plain HTTP." });
  }

  return {
    url: hops[0]!.url,
    finalUrl: last.url,
    status: last.status,
    redirects: hops.slice(0, -1).map((h) => ({ url: h.url, status: h.status })),
    httpsRedirect,
    score: s,
    grade: grade(s),
    findings,
  };
}

async function securityTxt(pageUrl: string, cfg: Config, fetcher: (u: string, c: Config) => Promise<Hop[]>): Promise<Finding> {
  const url = new URL("/.well-known/security.txt", pageUrl).toString();
  try {
    const hops = await fetcher(url, cfg);
    const last = hops[hops.length - 1]!;
    const type = String(last.headers["content-type"] ?? "");
    if (last.status === 200 && /text\/plain/i.test(type) && last.body !== undefined && /^contact:/im.test(last.body)) {
      const expires = /^expires:\s*(.+)$/im.exec(last.body)?.[1];
      if (expires && Date.parse(expires) < Date.now()) return { header: "security.txt", severity: "warn", message: `Present but expired on ${expires.trim().slice(0, 10)}.` };
      return { header: "security.txt", severity: "pass", message: "Published, with a contact for vulnerability reports." };
    }
  } catch {
    /* unreachable or refused: treat as absent */
  }
  return { header: "security.txt", severity: "info", message: "No /.well-known/security.txt (optional; tells researchers how to report vulnerabilities)." };
}

const ICON: Record<Severity, string> = { pass: "✅", warn: "⚠️", fail: "❌", info: "ℹ️" };

export function formatHeaders(r: HeadersResult): string {
  const lines = [`## Security headers for ${r.finalUrl}`, "", `**Grade ${r.grade}** (${r.score}/100) · HTTP ${r.status}`];
  if (r.redirects.length) lines.push("", `Redirects: ${[...r.redirects.map((x) => `${x.url} (${x.status})`), r.finalUrl].join(" → ")}`);
  lines.push("", "| | Header | Finding |", "|---|---|---|");
  const order: Severity[] = ["fail", "warn", "pass", "info"];
  for (const s of order) for (const x of r.findings.filter((y) => y.severity === s)) lines.push(`| ${ICON[s]} | ${x.header} | ${x.message.replace(/\|/g, "\\|")} |`);
  return lines.join("\n");
}
