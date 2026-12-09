import { describe, expect, it } from "vitest";
import { dnsLookup, formatDns, type DnsApi } from "../src/tools/dns.js";
import { PUBLIC_ONLY } from "./helpers.js";

const err = (code: string) => Object.assign(new Error(code), { code });

const fake: DnsApi = {
  resolve4: (async () => [{ address: "93.184.215.14", ttl: 300 }]) as never,
  resolve6: (async () => [{ address: "2606:2800:21f:cb07:6820:80da:af6b:8b2c", ttl: 300 }]) as never,
  resolveCname: async () => { throw err("ENODATA"); },
  resolveMx: async () => [{ priority: 20, exchange: "mx2.example.com" }, { priority: 10, exchange: "mx1.example.com" }],
  resolveTxt: async () => [["v=spf1 ", "-all"]],
  resolveNs: async () => ["b.iana-servers.net", "a.iana-servers.net"],
  resolveSoa: async () => ({ nsname: "ns.icann.org", hostmaster: "noc.dns.icann.org", serial: 1, refresh: 7200, retry: 3600, expire: 1209600, minttl: 3600 }),
  resolveCaa: async () => [{ critical: 0, type: "CAA", issue: "letsencrypt.org" } as never],
  resolveSrv: async () => { throw err("ETIMEOUT"); },
  reverse: async () => ["dns.google"],
};

describe("dnsLookup", () => {
  it("collects records, sorts MX by priority, joins TXT chunks and separates missing from errors", async () => {
    const r = await dnsLookup({ name: "Example.com", types: ["A", "AAAA", "CNAME", "MX", "TXT", "CAA", "SRV"] }, PUBLIC_ONLY, fake);
    expect(r.name).toBe("example.com");
    expect(r.records.filter((x) => x.type === "MX").map((x) => x.value)).toEqual(["mx1.example.com", "mx2.example.com"]);
    expect(r.records.find((x) => x.type === "TXT")?.value).toBe("v=spf1 -all");
    expect(r.records.find((x) => x.type === "CAA")?.value).toBe('0 issue "letsencrypt.org"');
    expect(r.missing).toEqual(["CNAME"]);
    expect(r.errors).toEqual([{ type: "SRV", error: "ETIMEOUT" }]);
  });

  it("does a reverse lookup for IP addresses", async () => {
    const r = await dnsLookup({ name: "8.8.8.8" }, PUBLIC_ONLY, fake);
    expect(r.records).toEqual([{ type: "PTR", value: "dns.google" }]);
  });

  it("formats a readable table", async () => {
    const text = formatDns(await dnsLookup({ name: "example.com", types: ["A", "MX"] }, PUBLIC_ONLY, fake));
    expect(text).toContain("| A | `93.184.215.14` | 300 |");
    expect(text).toContain("| MX | `10 mx1.example.com` |  |");
  });
});

import { parseResolver } from "../src/tools/dns.js";
import { LAB } from "./helpers.js";

describe("parseResolver", () => {
  it("accepts names, IPs and ports", () => {
    expect(parseResolver("cloudflare", PUBLIC_ONLY)).toContain("1.1.1.1");
    expect(parseResolver("system", PUBLIC_ONLY)).toEqual([]);
    expect(parseResolver("9.9.9.9", PUBLIC_ONLY)).toEqual(["9.9.9.9:53"]);
    expect(parseResolver("[2620:fe::fe]:853", PUBLIC_ONLY)).toEqual(["[2620:fe::fe]:853"]);
    expect(parseResolver("127.0.0.1:5353", LAB)).toEqual(["127.0.0.1:5353"]);
  });
  it("rejects junk and private resolvers by default", () => {
    expect(() => parseResolver("evil.example", PUBLIC_ONLY)).toThrow(/Unknown resolver/);
    expect(() => parseResolver("192.168.1.1", PUBLIC_ONLY)).toThrow(/Refusing/);
  });
});
