import { connect, type ConnectionOptions, type DetailedPeerCertificate, type TLSSocket } from "node:tls";
import { isIP } from "node:net";
import { resolveTarget, type Config, type ResolvedTarget } from "../guard.js";
import { pool } from "../net.js";

/** Most addresses probed per host, to keep the check quick and polite. */
export const MAX_ADDRESSES = 4;

export type AddressCheck = {
  address: string;
  family: 4 | 6;
  fingerprint256: string | null;
  trusted: boolean;
  daysRemaining: number | null;
  error: string | null;
};

export type CertInfo = {
  subject: string;
  issuer: string;
  serialNumber: string;
  validFrom: string;
  validTo: string;
  daysRemaining: number;
  altNames: string[];
  keyType?: string;
  keyBits?: number;
  fingerprint256: string;
  selfSigned: boolean;
};

export type TlsResult = {
  host: string;
  address: string;
  port: number;
  protocol: string | null;
  cipher: string | null;
  alpn: string | null;
  trusted: boolean;
  trustError: string | null;
  hostnameMatches: boolean;
  certificate: CertInfo;
  chain: { subject: string; issuer: string; validTo: string }[];
  handshakeMs: number;
  /** Whether the server supplied an OCSP response during the TLS handshake. */
  ocspStapled: boolean;
  /** Per-address results when the host resolves to more than one address. */
  addresses?: AddressCheck[];
  issues: string[];
};

const name = (o: Record<string, string | string[] | undefined> | undefined) =>
  !o ? "" : o.CN ? String(o.CN) : Object.entries(o).map(([k, v]) => `${k}=${v}`).join(", ");

function certInfo(c: DetailedPeerCertificate): CertInfo {
  const validTo = new Date(c.valid_to);
  const altNames = (c.subjectaltname ?? "")
    .split(/,\s*/)
    .filter(Boolean)
    .map((s) => s.replace(/^(DNS|IP Address):/, ""));
  const pub = c as DetailedPeerCertificate & { asn1Curve?: string; nistCurve?: string };
  return {
    subject: name(c.subject as never),
    issuer: name(c.issuer as never),
    serialNumber: c.serialNumber,
    validFrom: new Date(c.valid_from).toISOString(),
    validTo: validTo.toISOString(),
    daysRemaining: Math.floor((validTo.getTime() - Date.now()) / 86_400_000),
    altNames,
    keyType: pub.nistCurve || pub.asn1Curve ? `EC ${pub.nistCurve ?? pub.asn1Curve}` : c.bits ? "RSA" : undefined,
    keyBits: c.bits,
    fingerprint256: c.fingerprint256,
    selfSigned: c.issuerCertificate === c || JSON.stringify(c.subject) === JSON.stringify(c.issuer),
  };
}

export function hostnameMatches(host: string, altNames: string[], subject: string): boolean {
  const names = altNames.length ? altNames : [subject];
  const h = host.toLowerCase();
  return names.some((n) => {
    const p = n.toLowerCase();
    if (p === h) return true;
    if (p.startsWith("*.") && !isIP(h)) {
      const rest = h.slice(h.indexOf(".") + 1);
      return rest === p.slice(2) && h.indexOf(".") > 0;
    }
    return false;
  });
}

/** Compare what each address served and describe anything that differs from the first. */
export function compareAddresses(checks: AddressCheck[]): string[] {
  const issues: string[] = [];
  const base = checks.find((c) => c.fingerprint256);
  for (const c of checks) {
    if (c.error) issues.push(`${c.address} could not be checked: ${c.error}.`);
    else if (base && c.fingerprint256 !== base.fingerprint256) issues.push(`${c.address} serves a different certificate than ${base.address}. Make sure every server behind this name has the same certificate.`);
    // An address serving the same certificate as the first has the same problems, already reported once.
    const same = base && c !== base && c.fingerprint256 === base.fingerprint256;
    if (!c.error && !same && !c.trusted) issues.push(`${c.address} serves an untrusted certificate.`);
    if (!c.error && !same && c.daysRemaining !== null && c.daysRemaining < 0) issues.push(`${c.address} serves a certificate that expired ${-c.daysRemaining} days ago.`);
  }
  return issues;
}

export async function tlsInspect(
  input: { host: string; port?: number },
  cfg: Config,
  resolve: (h: string, c: Config) => Promise<ResolvedTarget> = resolveTarget,
): Promise<TlsResult> {
  const port = input.port ?? 443;
  const target = await resolve(input.host, cfg);
  const result = await inspectAddress(target, target.addresses[0]!, port, cfg);
  if (target.addresses.length > 1) {
    const probed = target.addresses.slice(0, MAX_ADDRESSES);
    const [first, ...rest] = probed;
    const others = await pool(rest, 2, async (a): Promise<AddressCheck> => {
      try {
        const r = await inspectAddress(target, a, port, cfg);
        return { address: a.address, family: a.family, fingerprint256: r.certificate.fingerprint256, trusted: r.trusted, daysRemaining: r.certificate.daysRemaining, error: null };
      } catch (e) {
        return { address: a.address, family: a.family, fingerprint256: null, trusted: false, daysRemaining: null, error: (e as Error).message };
      }
    });
    const firstCheck: AddressCheck = { address: first!.address, family: first!.family, fingerprint256: result.certificate.fingerprint256, trusted: result.trusted, daysRemaining: result.certificate.daysRemaining, error: null };
    result.addresses = [firstCheck, ...others];
    result.issues.push(...compareAddresses(result.addresses).filter((i) => !i.startsWith(`${first!.address} `)));
  }
  return result;
}

async function inspectAddress(target: ResolvedTarget, addr: ResolvedTarget["addresses"][number], port: number, cfg: Config): Promise<TlsResult> {
  const servername = isIP(target.host) ? undefined : target.host;

  const start = performance.now();
  let ocspResponse: Buffer | null = null;
  const socket = await new Promise<TLSSocket>((resolvePromise, reject) => {
    // Node.js supports requestOCSP at runtime, but the installed @types/node
    // ConnectionOptions definition does not currently expose this option.
    const options: ConnectionOptions & { requestOCSP: boolean } = {
      host: addr.address,
      port,
      servername,
      rejectUnauthorized: false,
      requestOCSP: true,
      ALPNProtocols: ["h2", "http/1.1"],
      timeout: cfg.timeoutMs,
    };
    const s = connect(options);
    s.on("OCSPResponse", (response) => {
      ocspResponse = response;
    });
    s.once("secureConnect", () => resolvePromise(s));
    s.once("timeout", () => {
      s.destroy();
      reject(new Error(`TLS handshake timed out after ${cfg.timeoutMs} ms`));
    });
    s.once("error", (e: NodeJS.ErrnoException) => reject(new Error(e.code === "ECONNREFUSED" ? `Port ${port} is closed on ${addr.address}` : e.message)));
  });
  const handshakeMs = Math.round(performance.now() - start);

  try {
    const peer = socket.getPeerCertificate(true);
    if (!peer || !peer.raw) throw new Error("The server did not present a certificate.");
    const certificate = certInfo(peer);
    const chain: TlsResult["chain"] = [];
    const seen = new Set<string>([peer.fingerprint256]);
    let cur = peer.issuerCertificate;
    while (cur && !seen.has(cur.fingerprint256) && chain.length < 6) {
      seen.add(cur.fingerprint256);
      chain.push({ subject: name(cur.subject as never), issuer: name(cur.issuer as never), validTo: new Date(cur.valid_to).toISOString() });
      cur = cur.issuerCertificate;
    }

    const protocol = socket.getProtocol();
    const cipher = socket.getCipher()?.standardName ?? socket.getCipher()?.name ?? null;
    const trusted = socket.authorized;
    const trustError = trusted ? null : String(socket.authorizationError ?? "untrusted");
    const matches = hostnameMatches(target.host, certificate.altNames, certificate.subject);

    const issues: string[] = [];
    if (!trusted) issues.push(`Certificate is not trusted: ${trustError}.`);
    if (!matches) issues.push(`Certificate does not cover ${target.host} (covers: ${certificate.altNames.slice(0, 6).join(", ") || certificate.subject}).`);
    if (certificate.daysRemaining < 0) issues.push(`Certificate expired ${-certificate.daysRemaining} days ago.`);
    else if (certificate.daysRemaining < 14) issues.push(`Certificate expires in ${certificate.daysRemaining} days. Renew it now.`);
    else if (certificate.daysRemaining < 30) issues.push(`Certificate expires in ${certificate.daysRemaining} days.`);
    if (protocol && /^TLSv1(\.1)?$/.test(protocol)) issues.push(`${protocol} is deprecated. Enable TLS 1.2 and 1.3 only.`);
    if (certificate.keyType === "RSA" && (certificate.keyBits ?? 0) < 2048) issues.push(`RSA key is only ${certificate.keyBits} bits.`);

    return { host: target.host, address: addr.address, port, protocol, cipher, alpn: socket.alpnProtocol || null, trusted, trustError, hostnameMatches: matches, certificate, chain, handshakeMs, ocspStapled: ocspResponse !== null, issues };
  } finally {
    socket.destroy();
  }
}

export function formatTls(r: TlsResult): string {
  const c = r.certificate;
  const ok = r.issues.length === 0;
  const lines = [
    `## TLS for ${r.host}:${r.port}`,
    "",
    ok ? "**✅ Certificate valid and trusted**" : "**❌ Problems found**",
    ...(ok ? [] : ["", ...r.issues.map((i) => `- ${i}`)]),
    "",
    `ℹ️ ${r.ocspStapled ? "OCSP response stapled." : "OCSP response not stapled."}`,
    "",
    "| | |",
    "|---|---|",
    `| Subject | ${c.subject} |`,
    `| Issuer | ${c.issuer} |`,
    `| Valid until | ${c.validTo.slice(0, 10)} (${c.daysRemaining} days) |`,
    `| Covers | ${c.altNames.slice(0, 8).join(", ")}${c.altNames.length > 8 ? ` +${c.altNames.length - 8} more` : ""} |`,
    `| Key | ${c.keyType ?? "unknown"}${c.keyBits ? ` ${c.keyBits}-bit` : ""} |`,
    `| Protocol | ${r.protocol ?? "?"} · ${r.cipher ?? "?"} |`,
    `| ALPN | ${r.alpn ?? "none"} |`,
    `| OCSP stapling | ${r.ocspStapled ? "OCSP response stapled" : "OCSP response not stapled"} |`,
    `| Handshake | ${r.handshakeMs} ms via ${r.address} |`,
  ];
  if (r.addresses && r.addresses.length > 1) {
    lines.push("", "| Address | Certificate | Status |", "|---|---|---|");
    for (const a of r.addresses) {
      const status = a.error ? `⚠️ ${a.error}` : a.trusted && (a.daysRemaining ?? 0) >= 0 ? "ok" : "❌ untrusted or expired";
      lines.push(`| ${a.address} | ${a.fingerprint256 ? a.fingerprint256.slice(0, 11) + "…" : "n/a"} | ${status} |`);
    }
  }
  if (r.chain.length) lines.push("", `Chain: ${[c.subject, ...r.chain.map((x) => x.subject)].join(" → ")}`);
  return lines.join("\n");
}
