import { describe, expect, it } from "vitest";
import { analyseSpf, emailSecurity, formatEmail, parseTags } from "../src/tools/email.js";
import type { DnsApi } from "../src/tools/dns.js";
import { PUBLIC_ONLY } from "./helpers.js";

const nodata = () => Promise.reject(Object.assign(new Error("ENODATA"), { code: "ENODATA" }));

function zone(txt: Record<string, string[]>, mx: { priority: number; exchange: string }[] = []): DnsApi {
  return {
    resolveTxt: async (name: string) => (txt[name] ? txt[name]!.map((v) => [v]) : nodata()),
    resolveMx: async () => (mx.length ? mx : nodata()),
  } as unknown as DnsApi;
}

describe("analyseSpf", () => {
  it("counts lookups and reads the all qualifier", () => {
    expect(analyseSpf("v=spf1 include:_spf.google.com mx a ip4:1.2.3.4 -all")).toEqual({ all: "-all", lookups: 3, problems: [] });
    expect(analyseSpf("v=spf1 +all").all).toBe("+all");
    expect(analyseSpf("v=spf1 " + "include:x.com ".repeat(11) + "~all").problems[0]).toMatch(/11 DNS lookups/);
    expect(analyseSpf("v=spf1 ptr -all").problems[0]).toMatch(/ptr/);
  });
});

describe("parseTags", () => {
  it("parses DMARC-style tags", () => {
    expect(parseTags("v=DMARC1; p=reject; rua=mailto:a@b.c; pct=50")).toEqual({ v: "DMARC1", p: "reject", rua: "mailto:a@b.c", pct: "50" });
  });
});

describe("emailSecurity", () => {
  it("gives a well-configured domain A+", async () => {
    const api = zone(
      {
        "example.com": ["v=spf1 include:_spf.google.com -all", "google-site-verification=abc"],
        "_dmarc.example.com": ["v=DMARC1; p=reject; rua=mailto:dmarc@example.com"],
        "_mta-sts.example.com": ["v=STSv1; id=1"],
        "_smtp._tls.example.com": ["v=TLSRPTv1; rua=mailto:tls@example.com"],
        "google._domainkey.example.com": ["v=DKIM1; k=rsa; p=MIIB..."],
      },
      [{ priority: 1, exchange: "smtp.google.com" }],
    );
    const r = await emailSecurity({ domain: "example.com" }, PUBLIC_ONLY, api);
    expect(r.grade).toBe("A+");
    expect(r.checks.find((c) => c.name === "DKIM")?.message).toMatch(/google/);
    expect(formatEmail(r)).toContain("Grade A+");
  });

  it("fails a domain with no SPF or DMARC", async () => {
    const r = await emailSecurity({ domain: "bare.example" }, PUBLIC_ONLY, zone({}, [{ priority: 10, exchange: "mx.bare.example" }]));
    expect(r.score).toBeLessThanOrEqual(50);
    const fails = r.checks.filter((c) => c.status === "fail").map((c) => c.name);
    expect(fails).toEqual(expect.arrayContaining(["SPF", "DMARC"]));
  });

  it("flags duplicate SPF records, +all and p=none", async () => {
    const dup = await emailSecurity({ domain: "d.example" }, PUBLIC_ONLY, zone({ "d.example": ["v=spf1 -all", "v=spf1 ~all"] }));
    expect(dup.checks.find((c) => c.name === "SPF")?.message).toMatch(/More than one SPF/);
    const open = await emailSecurity({ domain: "o.example" }, PUBLIC_ONLY, zone({ "o.example": ["v=spf1 +all"], "_dmarc.o.example": ["v=DMARC1; p=none"] }));
    const msgs = open.checks.map((c) => c.message).join("\n");
    expect(msgs).toMatch(/lets any server send/);
    expect(msgs).toMatch(/Policy is `none`/);
    expect(msgs).toMatch(/No `rua`/);
  });

  it("refuses to grade a domain that does not exist", async () => {
    const api = { resolveTxt: () => Promise.reject(Object.assign(new Error(), { code: "ENOTFOUND" })), resolveMx: () => Promise.reject(Object.assign(new Error(), { code: "ENOTFOUND" })) } as unknown as DnsApi;
    await expect(emailSecurity({ domain: "nope.example" }, PUBLIC_ONLY, api)).rejects.toThrow(/not found in DNS/);
  });

  it("recognises a null MX and skips inbound-only checks", async () => {
    const r = await emailSecurity({ domain: "n.example" }, PUBLIC_ONLY, zone({ "n.example": ["v=spf1 -all"], "_dmarc.n.example": ["v=DMARC1; p=reject; rua=mailto:x@n.example"] }, [{ priority: 0, exchange: "" }]));
    expect(r.checks.find((c) => c.name === "MX")?.message).toMatch(/Null MX/);
    expect(r.checks.some((c) => c.name === "MTA-STS")).toBe(false);
  });
});
