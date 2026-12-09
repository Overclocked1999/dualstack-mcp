/**
 * probe_status: reads live results from dualstack-probe devices (ESP32 boards
 * that check IPv4/IPv6 reachability from inside the user's own network).
 *
 * Probes live on the LAN, so this tool deliberately does not apply the
 * public-address guard. Instead it only ever contacts the URLs the user listed
 * in DUALSTACK_PROBES; the model picks a probe by name and cannot supply a URL.
 */

import { get as httpGet } from "node:http";
import { get as httpsGet } from "node:https";
import { z } from "zod";
import type { Config } from "../guard.js";

export type ProbeMap = Map<string, URL>;

const NAME = /^[a-z0-9][a-z0-9_-]{0,31}$/i;
const MAX_BYTES = 512 * 1024;

/** Parses "home=http://probe.local,office=http://10.0.0.20". Throws on anything ambiguous. */
export function parseProbes(raw: string | undefined): ProbeMap {
  const out: ProbeMap = new Map();
  for (const part of (raw ?? "").split(",").map((s) => s.trim()).filter(Boolean)) {
    const eq = part.indexOf("=");
    const name = eq > 0 ? part.slice(0, eq).trim() : "";
    const value = eq > 0 ? part.slice(eq + 1).trim() : "";
    if (!NAME.test(name)) throw new Error(`DUALSTACK_PROBES: "${part}" should look like name=http://address (name: letters, digits, - or _).`);
    let url: URL;
    try {
      url = new URL(value);
    } catch {
      throw new Error(`DUALSTACK_PROBES: "${value}" is not a URL.`);
    }
    if (url.protocol !== "http:" && url.protocol !== "https:") throw new Error(`DUALSTACK_PROBES: ${name} must use http or https.`);
    if (url.username || url.password || url.search || url.hash) throw new Error(`DUALSTACK_PROBES: ${name} must be a plain URL without credentials, query or fragment.`);
    if (out.has(name.toLowerCase())) throw new Error(`DUALSTACK_PROBES: probe "${name}" is listed twice.`);
    url.pathname = url.pathname.replace(/\/+$/, "") + "/status.json";
    out.set(name.toLowerCase(), url);
  }
  return out;
}

const family = z.object({
  addresses: z.array(z.string()),
  ok: z.boolean(),
  ms: z.number().nullable(),
  error: z.string().nullable(),
  successRate: z.number().nullable(),
});

export const probeDocument = z.object({
  schema: z.literal(1),
  probe: z.string(),
  firmware: z.string(),
  uptimeS: z.number(),
  intervalS: z.number(),
  lastCheckS: z.number().nullable(),
  network: z.object({ ssid: z.string(), rssi: z.number(), ipv4: z.string(), ipv6LinkLocal: z.string(), ipv6Global: z.array(z.string()), ipv6Route: z.boolean() }),
  targets: z.array(
    z.object({ host: z.string(), port: z.number(), checked: z.boolean(), verdict: z.string().nullable(), ipv4: family, ipv6: family, runs: z.number() }),
  ),
});

export type ProbeDocument = z.infer<typeof probeDocument>;
export type ProbeReading = { name: string; url: string } & ({ ok: true; status: ProbeDocument } | { ok: false; error: string });
export type ProbeStatusResult = { probes: ProbeReading[] };

export type Fetcher = (url: URL, timeoutMs: number) => Promise<string>;

/** GET with a timeout, no redirects and a size cap. */
export const fetchText: Fetcher = (url, timeoutMs) =>
  new Promise((resolve, reject) => {
    const get = url.protocol === "https:" ? httpsGet : httpGet;
    const req = get(url, { agent: false, timeout: timeoutMs, headers: { accept: "application/json" } }, (res) => {
      if (res.statusCode !== 200) {
        res.resume();
        reject(new Error(`HTTP ${res.statusCode}${res.statusCode && res.statusCode >= 300 && res.statusCode < 400 ? " (redirects are not followed)" : ""}`));
        return;
      }
      let size = 0;
      const chunks: Buffer[] = [];
      res.on("data", (c: Buffer) => {
        size += c.length;
        if (size > MAX_BYTES) {
          req.destroy(new Error("response is too large to be a probe status"));
          return;
        }
        chunks.push(c);
      });
      res.on("end", () => resolve(Buffer.concat(chunks).toString("utf8")));
      res.on("error", reject);
    });
    req.on("timeout", () => req.destroy(new Error(`no answer within ${timeoutMs} ms`)));
    req.on("error", reject);
  });

export async function probeStatus(input: { name?: string }, cfg: Config, probes: ProbeMap, fetcher: Fetcher = fetchText): Promise<ProbeStatusResult> {
  if (!probes.size) throw new Error("No probes configured. Set DUALSTACK_PROBES, e.g. DUALSTACK_PROBES=home=http://homelab-probe.local");
  let chosen = [...probes];
  if (input.name) {
    const url = probes.get(input.name.toLowerCase());
    if (!url) throw new Error(`Unknown probe "${input.name}". Configured probes: ${[...probes.keys()].join(", ")}.`);
    chosen = [[input.name.toLowerCase(), url]];
  }
  const readings = await Promise.all(
    chosen.map(async ([name, url]): Promise<ProbeReading> => {
      try {
        const text = await fetcher(url, cfg.timeoutMs);
        let json: unknown;
        try {
          json = JSON.parse(text);
        } catch {
          throw new Error("the answer is not JSON; is this a dualstack-probe?");
        }
        const parsed = probeDocument.safeParse(json);
        if (!parsed.success) throw new Error("the answer is not a dualstack-probe status (schema 1)");
        return { name, url: url.href, ok: true, status: parsed.data };
      } catch (err) {
        return { name, url: url.href, ok: false, error: (err as Error).message };
      }
    }),
  );
  return { probes: readings };
}

const VERDICT: Record<string, string> = {
  "dual-stack": "✅ dual-stack",
  "ipv4-only": "⚠️ IPv4 only",
  "ipv6-only": "⚠️ IPv6 only",
  "ipv6-broken": "❌ IPv6 broken",
  "ipv4-broken": "❌ IPv4 broken",
  unreachable: "❌ unreachable",
};

/** Probe data comes from a device on the network: keep it from breaking the Markdown table. */
const cell = (s: string) => s.replace(/[|`\r\n]/g, " ");

const fam = (f: z.infer<typeof family>) =>
  !f.addresses.length ? "no records" : f.ok ? `✅ ${f.ms} ms${f.successRate !== null ? ` (${f.successRate}%)` : ""}` : `❌ ${cell(f.error ?? "failed")}`;

const ago = (s: number) => (s < 120 ? `${s} s` : s < 7200 ? `${Math.round(s / 60)} min` : `${Math.round(s / 3600)} h`);

export function formatProbes(r: ProbeStatusResult): string {
  const out: string[] = [];
  for (const p of r.probes) {
    out.push(`## Probe: ${p.name}`, "");
    if (!p.ok) {
      out.push(`❌ Could not read ${p.url}: ${p.error}`, "");
      continue;
    }
    const s = p.status;
    const n = s.network;
    out.push(
      `**${cell(s.probe)}** · firmware ${cell(s.firmware)} · up ${ago(s.uptimeS)} · ${s.lastCheckS === null ? "first check still running" : `last check ${ago(Math.max(0, s.uptimeS - s.lastCheckS))} ago`}`,
      "",
      `Network: ${cell(n.ssid)} (${n.rssi} dBm) · IPv4 \`${cell(n.ipv4)}\` · IPv6 ${n.ipv6Global.length ? n.ipv6Global.map((a) => `\`${cell(a)}\``).join(", ") : "**none: no global IPv6 address, so IPv6 can't work from this network**"}`,
      "",
      "| Target | Verdict | IPv4 | IPv6 |",
      "|---|---|---|---|",
    );
    for (const t of s.targets) {
      out.push(`| \`${cell(t.host)}:${t.port}\` | ${t.checked ? (VERDICT[t.verdict ?? ""] ?? cell(t.verdict ?? "")) : "waiting"} | ${t.checked ? fam(t.ipv4) : ""} | ${t.checked ? fam(t.ipv6) : ""} |`);
    }
    out.push("");
  }
  return out.join("\n").trimEnd();
}
