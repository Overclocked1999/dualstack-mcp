import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { auditHeaders, formatHeaders, grade, headersAudit } from "../src/tools/headers.js";
import { fetchChain } from "../src/http.js";
import { httpServer, httpsServer, LAB, PUBLIC_ONLY } from "./helpers.js";

const STRONG = {
  "strict-transport-security": "max-age=63072000; includeSubDomains; preload",
  "content-security-policy": "default-src 'self'; frame-ancestors 'none'",
  "x-content-type-options": "nosniff",
  "x-frame-options": "DENY",
  "referrer-policy": "strict-origin-when-cross-origin",
  "permissions-policy": "camera=(), microphone=()",
  "cross-origin-opener-policy": "same-origin",
};

describe("auditHeaders", () => {
  it("gives a strong configuration A+", () => {
    const r = auditHeaders(STRONG, true);
    expect(r.score).toBe(100);
    expect(grade(r.score)).toBe("A+");
  });

  it("penalises missing headers, weak CSP, leaks and insecure cookies", () => {
    const r = auditHeaders(
      {
        "content-security-policy": "script-src 'self' 'unsafe-inline' 'unsafe-eval'",
        server: "nginx/1.18.0",
        "x-powered-by": "Express",
        "set-cookie": ["sid=abc; Path=/"],
      },
      true,
    );
    const msgs = r.findings.map((f) => `${f.header}: ${f.message}`).join("\n");
    expect(msgs).toMatch(/Strict-Transport-Security: Missing/);
    expect(msgs).toMatch(/unsafe-inline/);
    expect(msgs).toMatch(/X-Powered-By/);
    expect(msgs).toMatch(/lacks Secure, HttpOnly, SameSite/);
    expect(r.score).toBeLessThan(40);
  });

  it("does not demand HSTS over plain HTTP", () => {
    expect(auditHeaders({}, false).findings.find((f) => f.header === "Strict-Transport-Security")?.severity).toBe("info");
  });
});

describe("headersAudit over real connections", () => {
  let https: Awaited<ReturnType<typeof httpsServer>>;
  let http: Awaited<ReturnType<typeof httpServer>>;
  beforeAll(async () => {
    https = await httpsServer("localhost", (q, res) => {
      if (q.url === "/.well-known/security.txt") {
        res.writeHead(200, { "content-type": "text/plain; charset=utf-8" });
        return res.end("Contact: mailto:security@example.com\nExpires: 2099-01-01T00:00:00Z\n");
      }
      res.writeHead(200, { ...STRONG, "alt-svc": 'h3=":443"; ma=86400' });
      res.end("hi");
    });
    http = await httpServer((_q, res) => {
      res.writeHead(301, { location: `https://localhost:${https.port}/` });
      res.end();
    });
  });
  afterAll(async () => {
    await https.close();
    await http.close();
  });

  it("follows the HTTP→HTTPS redirect and grades the final page", async () => {
    const r = await headersAudit({ url: `http://localhost:${http.port}/` }, LAB);
    expect(r.httpsRedirect).toBe(true);
    expect(r.redirects).toHaveLength(1);
    expect(r.grade).toBe("A+");
    expect(formatHeaders(r)).toContain("Grade A+");
    expect(r.findings.find((f) => f.header === "HTTP/3")?.severity).toBe("pass");
    expect(r.findings.find((f) => f.header === "security.txt")?.severity).toBe("pass");
  });

  it("reports a missing security.txt and no HTTP/3 without penalty", async () => {
    const plain = await httpServer((_q, res) => {
      res.writeHead(404, { "content-type": "text/html" });
      res.end("nope");
    });
    const r = await headersAudit({ url: `http://localhost:${plain.port}/` }, LAB);
    await plain.close();
    expect(r.findings.find((f) => f.header === "security.txt")?.severity).toBe("info");
    expect(r.findings.find((f) => f.header === "HTTP/3")?.severity).toBe("info");
  });

  it("refuses private targets by default, at connection time", async () => {
    await expect(fetchChain(`http://localhost:${http.port}/`, PUBLIC_ONLY)).rejects.toThrow(/Refusing to probe localhost/);
    await expect(fetchChain(`http://127.0.0.1:${http.port}/`, PUBLIC_ONLY)).rejects.toThrow(/loopback/);
  });

  it("rejects non-http schemes and credentials", async () => {
    await expect(fetchChain("file:///etc/passwd", LAB)).rejects.toThrow(/Only http/);
    await expect(fetchChain("https://user:pw@example.com", LAB)).rejects.toThrow(/credentials/);
  });
});
