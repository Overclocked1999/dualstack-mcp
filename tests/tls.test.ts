import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { formatTls, hostnameMatches, tlsInspect } from "../src/tools/tls.js";
import { fakeResolve, httpsServer, LAB } from "./helpers.js";

let good: Awaited<ReturnType<typeof httpsServer>>;
let expired: Awaited<ReturnType<typeof httpsServer>>;
beforeAll(async () => {
  good = await httpsServer("localhost", (_q, s) => s.end("ok"));
  expired = await httpsServer("expired", (_q, s) => s.end("ok"));
});
afterAll(async () => {
  await good.close();
  await expired.close();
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
