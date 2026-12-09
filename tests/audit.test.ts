import { describe, expect, it } from "vitest";
import { formatAudit, siteAudit, type AuditDeps } from "../src/tools/audit.js";
import { PUBLIC_ONLY } from "./helpers.js";

const goodDeps: AuditDeps = {
  dualstack: async () => ({ host: "x", port: 443, ipv4: [], ipv6: [], verdict: "dual-stack", ipv6Untested: false, notes: [] }),
  tls: async () =>
    ({ protocol: "TLSv1.3", issues: [], trusted: true, hostnameMatches: true, certificate: { daysRemaining: 80 } }) as never,
  headers: async () => ({ score: 100, grade: "A+", findings: [] }) as never,
  email: async () => ({ score: 100, grade: "A+", checks: [] }) as never,
  caa: async () => ['0 issue "letsencrypt.org"'],
};

describe("siteAudit", () => {
  it("combines areas into one grade", async () => {
    const r = await siteAudit({ host: "www.example.com" }, PUBLIC_ONLY, goodDeps);
    expect(r.grade).toBe("A+");
    expect(r.fixes).toEqual([]);
    expect(formatAudit(r)).toContain("No problems found");
  });

  it("collects fixes from failing areas and survives a failing check", async () => {
    let emailDomain = "";
    const r = await siteAudit({ host: "www.example.com" }, PUBLIC_ONLY, {
      ...goodDeps,
      dualstack: async () => ({ host: "x", port: 443, ipv4: [], ipv6: [], verdict: "ipv4-only", ipv6Untested: false, notes: ["No AAAA records."] }),
      headers: async () => ({ score: 60, grade: "C", findings: [{ header: "Content-Security-Policy", severity: "fail", message: "Missing." }] }) as never,
      email: async ({ domain }) => {
        emailDomain = domain;
        throw new Error("DNS timeout");
      },
      caa: async () => [],
    });
    expect(emailDomain).toBe("example.com");
    expect(r.fixes).toEqual(expect.arrayContaining(["No AAAA records.", "Content-Security-Policy: Missing.", expect.stringMatching(/^CAA:/)]));
    expect(r.areas.find((a) => a.area === "Email")?.summary).toBe("DNS timeout");
    expect(r.score).toBeLessThan(85);
  });

  it("does not blame the site when IPv6 can't be tested from this machine", async () => {
    const r = await siteAudit({ host: "example.com" }, PUBLIC_ONLY, {
      ...goodDeps,
      dualstack: async () => ({ host: "x", port: 443, ipv4: [], ipv6: [], verdict: "ipv6-broken", ipv6Untested: true, notes: ["no IPv6 route here"] }),
    });
    expect(r.areas.find((a) => a.area === "IPv4/IPv6")).toMatchObject({ score: 90, summary: expect.stringMatching(/untested/) });
    expect(r.fixes).not.toContain("no IPv6 route here");
  });

  it("lists checks that could not run first, grouped by reason", async () => {
    const refused = async () => { throw new Error("Refusing to probe x (127.0.0.1): loopback address."); };
    const r = await siteAudit({ host: "example.com" }, PUBLIC_ONLY, { ...goodDeps, dualstack: refused, tls: refused, headers: refused });
    expect(r.fixes[0]).toBe("Could not check IPv4/IPv6, TLS, Security headers: Refusing to probe x (127.0.0.1): loopback address.");
  });
});
