import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { compareAddresses, formatTls, hostnameMatches, tlsInspect, type AddressCheck } from "../src/tools/tls.js";
import { fakeResolve, httpsServer, LAB } from "./helpers.js";

let good: Awaited<ReturnType<typeof httpsServer>>;
let expired: Awaited<ReturnType<typeof httpsServer>>;
let stapled: Awaited<ReturnType<typeof httpsServer>>;
beforeAll(async () => {
  good = await httpsServer("localhost", (_q, s) => s.end("ok"));
  expired = await httpsServer("expired", (_q, s) => s.end("ok"));
  stapled = await httpsServer("localhost", (_q, s) => s.end("ok"), { stapleOcsp: true });
});
afterAll(async () => {
  await good.close();
  await expired.close();
  await stapled.close();
});

const local = fakeResolve([{ address: "127.0.0.1", family: 4 }], "localhost");

describe("tlsInspect", () => {
  it("reads certificate, protocol and ALPN, and flags a self-signed cert as untrusted", async () => {
    const r = await tlsInspect({ host: "localhost", port: good.port }, LAB, local);
    expect(r.certificate.subject).toBe("localhost");
    expect(r.certificate.altNames).toContain("localhost");
    expect(r.certificate.keyType).toMatch(/^EC/);
    expect(r.protocol).toBe("TLSv1.3");
    expect(r.alpn).toBe("h2");
    expect(r.hostnameMatches).toBe(true);
    expect(r.trusted).toBe(false);
    expect(r.issues.join(" ")).toMatch(/not trusted/);
    expect(formatTls(r)).toContain("| Subject | localhost |");
  });

  it("reports when the server staples an OCSP response", async () => {
    const r = await tlsInspect({ host: "localhost", port: stapled.port }, LAB, local);
    expect(r.ocspStapled).toBe(true);
    expect(formatTls(r)).toContain("| OCSP stapling | OCSP response stapled |");
    expect(formatTls(r)).toContain("ℹ️ OCSP response stapled.");
  });

  it("reports when the server does not staple an OCSP response", async () => {
    const r = await tlsInspect({ host: "localhost", port: good.port }, LAB, local);
    expect(r.ocspStapled).toBe(false);
    expect(formatTls(r)).toContain("| OCSP stapling | OCSP response not stapled |");
    expect(formatTls(r)).toContain("ℹ️ OCSP response not stapled.");
    expect(r.issues.join(" ")).not.toMatch(/OCSP/);
  });

  it("flags expired certificates and hostname mismatches", async () => {
    const r = await tlsInspect({ host: "localhost", port: expired.port }, LAB, local);
    expect(r.certificate.daysRemaining).toBeLessThan(0);
    expect(r.issues.join(" ")).toMatch(/expired/);
    expect(r.hostnameMatches).toBe(false);
    expect(r.issues.join(" ")).toMatch(/does not cover localhost/);
  });

  it("explains a closed port", async () => {
    await good.close();
    good = await httpsServer("localhost", (_q, s) => s.end("ok"));
    await expect(tlsInspect({ host: "localhost", port: 1 }, LAB, local)).rejects.toThrow(/closed|ECONNREFUSED|EACCES/);
  });
});

describe("hostnameMatches", () => {
  it("handles wildcards correctly", () => {
    expect(hostnameMatches("a.example.com", ["*.example.com"], "")).toBe(true);
    expect(hostnameMatches("example.com", ["*.example.com"], "")).toBe(false);
    expect(hostnameMatches("a.b.example.com", ["*.example.com"], "")).toBe(false);
    expect(hostnameMatches("EXAMPLE.com", ["example.com"], "")).toBe(true);
  });
});

const chk = (address: string, fp: string | null, over: Partial<AddressCheck> = {}): AddressCheck => ({
  address, family: address.includes(":") ? 6 : 4, fingerprint256: fp, trusted: true, daysRemaining: 60, error: null, ...over,
});

describe("multiple addresses", () => {
  it("reports no issues when every address serves the same certificate", () => {
    expect(compareAddresses([chk("1.1.1.1", "AA"), chk("2606::1", "AA")])).toEqual([]);
  });

  it("reports a shared bad certificate once, not once per address", () => {
    const bad = { trusted: false };
    expect(compareAddresses([chk("1.1.1.1", "AA", bad), chk("1.1.1.2", "AA", bad), chk("1.1.1.3", "AA", bad)])).toEqual(["1.1.1.1 serves an untrusted certificate."]);
  });

  it("flags an address serving a different, expired or untrusted certificate", () => {
    const out = compareAddresses([chk("1.1.1.1", "AA"), chk("1.1.1.2", "BB", { trusted: false, daysRemaining: -3 })]).join(" ");
    expect(out).toMatch(/1\.1\.1\.2 serves a different certificate/);
    expect(out).toMatch(/untrusted/);
    expect(out).toMatch(/expired 3 days ago/);
  });

  it("probes extra addresses, reports unreachable ones and caps the count", async () => {
    const many = fakeResolve(
      [
        { address: "127.0.0.1", family: 4 },
        { address: "127.0.0.1", family: 4 },
        { address: "::1", family: 6 },
        { address: "127.0.0.1", family: 4 },
        { address: "127.0.0.1", family: 4 },
      ],
      "localhost",
    );
    const r = await tlsInspect({ host: "localhost", port: good.port }, LAB, many);
    expect(r.addresses).toHaveLength(4);
    expect(r.addresses![1]!.fingerprint256).toBe(r.certificate.fingerprint256);
    expect(r.addresses![2]!.error).toBeTruthy();
    expect(r.issues.join(" ")).toMatch(/::1 could not be checked/);
    expect(formatTls(r)).toContain("| Address | Certificate | Status |");
  });

  it("leaves single-address results unchanged", async () => {
    const r = await tlsInspect({ host: "localhost", port: good.port }, LAB, local);
    expect(r.addresses).toBeUndefined();
  });
});
