/**
 * Minimal HTTP(S) client whose DNS lookup runs through the public-address
 * guard on *every* connection, including each redirect hop. Checking a URL
 * once and then letting fetch() resolve it again would leave room for DNS
 * rebinding; here the address that is checked is the address we connect to.
 */

import { request as httpRequest, type IncomingHttpHeaders } from "node:http";
import { request as httpsRequest } from "node:https";
import { lookup as dnsLookup } from "node:dns";
import { isIP, type LookupFunction } from "node:net";
import { assertPublic, normaliseHost, TargetError, type Config } from "./guard.js";

export type Hop = { url: string; status: number; headers: IncomingHttpHeaders; address?: string; ms: number; body?: string };

export function guardedLookup(cfg: Config): LookupFunction {
  return (hostname, options, callback) => {
    dnsLookup(hostname, { ...options, all: true, verbatim: true }, (err, addresses) => {
      if (err) return callback(err, "", 4);
      const list = addresses as unknown as { address: string; family: number }[];
      try {
        assertPublic(hostname, list.map((a) => a.address), cfg);
      } catch (e) {
        return callback(e as NodeJS.ErrnoException, "", 4);
      }
      if ((options as { all?: boolean }).all) return (callback as unknown as (e: null, a: typeof list) => void)(null, list);
      const first = list[0]!;
      callback(null, first.address, first.family);
    });
  };
}

function once(url: URL, cfg: Config, method: string): Promise<Hop> {
  return new Promise((resolve, reject) => {
    const start = performance.now();
    if (isIP(url.hostname.replace(/^\[|\]$/g, ""))) {
      try {
        assertPublic(url.hostname, [url.hostname.replace(/^\[|\]$/g, "")], cfg);
      } catch (e) {
        return reject(e);
      }
    }
    const req = (url.protocol === "https:" ? httpsRequest : httpRequest)(
      url,
      {
        method,
        // A fresh connection every time: a pooled keep-alive socket would skip the guarded lookup.
        agent: false,
        lookup: guardedLookup(cfg),
        timeout: cfg.timeoutMs,
        headers: { "User-Agent": "dualstack-mcp (+https://github.com/Overclocked1999/dualstack-mcp)", Accept: "text/html,*/*;q=0.8" },
        // Headers are audited whatever the certificate; tls_inspect reports trust separately.
        rejectUnauthorized: false,
      },
      (res) => {
        const address = res.socket?.remoteAddress;
        const base = { url: url.toString(), status: res.statusCode ?? 0, headers: res.headers, address };
        // Keep up to 16 KB of plain-text bodies (security.txt); everything else is discarded.
        const keep = /^text\/plain/i.test(String(res.headers["content-type"] ?? ""));
        const chunks: Buffer[] = [];
        let read = 0;
        res.on("data", (chunk: Buffer) => {
          read += chunk.length;
          if (keep && read <= 16 * 1024) chunks.push(chunk);
          if (read > 256 * 1024) res.destroy();
        });
        const done = () => resolve({ ...base, ms: Math.round(performance.now() - start), body: keep ? Buffer.concat(chunks).toString("utf8") : undefined });
        res.on("end", done);
        res.on("close", done);
        res.on("error", done);
      },
    );
    req.on("timeout", () => req.destroy(new Error(`No response within ${cfg.timeoutMs} ms`)));
    req.on("error", (e) => reject(e instanceof TargetError ? e : new Error((e as NodeJS.ErrnoException).code ?? e.message)));
    req.end();
  });
}

export function normaliseUrl(input: string): URL {
  const raw = input.trim();
  const withScheme = /^[a-z][a-z0-9+.-]*:\/\//i.test(raw) ? raw : `https://${raw}`;
  let url: URL;
  try {
    url = new URL(withScheme);
  } catch {
    throw new TargetError(`"${input}" is not a valid URL.`);
  }
  if (url.protocol !== "http:" && url.protocol !== "https:") throw new TargetError("Only http:// and https:// URLs are supported.");
  if (url.username || url.password) throw new TargetError("URLs with credentials are not allowed.");
  normaliseHost(url.hostname);
  return url;
}

export async function fetchChain(input: string, cfg: Config, maxRedirects = 5): Promise<Hop[]> {
  let url = normaliseUrl(input);
  const hops: Hop[] = [];
  for (let i = 0; i <= maxRedirects; i++) {
    const hop = await once(url, cfg, "GET");
    hops.push(hop);
    const loc = hop.headers.location;
    if (hop.status >= 300 && hop.status < 400 && loc) {
      url = normaliseUrl(new URL(loc, url).toString());
      continue;
    }
    return hops;
  }
  throw new TargetError(`More than ${maxRedirects} redirects.`);
}
