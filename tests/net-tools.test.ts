import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { dualstackCheck, formatDualstack } from "../src/tools/dualstack.js";
import { portCheck, formatPorts } from "../src/tools/ports.js";
import type { tcpConnect } from "../src/net.js";
import { closedPort, fakeResolve, LAB, tcpServer } from "./helpers.js";

let open: Awaited<ReturnType<typeof tcpServer>>;
let shut: number;
beforeAll(async () => {
  open = await tcpServer();
  shut = await closedPort();
});
afterAll(() => open.close());

describe("dualstackCheck", () => {
  const both = fakeResolve([{ address: "192.0.2.10", family: 4 }, { address: "2001:db8::10", family: 6 }]);
  type Connect = typeof tcpConnect;
  const ok: Connect = async () => ({ ok: true, ms: 12 });
  const refused: Connect = async () => ({ ok: false, state: "closed", error: "ECONNREFUSED", ms: 3 });
  const noRoute: Connect = async () => ({ ok: false, state: "unreachable", error: "ENETUNREACH", ms: 1 });
  const none = async () => [] as string[];
  const by6 = (v4: Connect, v6: Connect): Connect => (address, port, t) => (address.includes(":") ? v6 : v4)(address, port, t);

  it("reports dual-stack when both families connect", async () => {
    const r = await dualstackCheck({ host: "x" }, LAB, both, ok);
    expect(r.verdict).toBe("dual-stack");
    expect(formatDualstack(r)).toContain("Dual-stack");
  });

  it("reports IPv4-only with advice when there is no AAAA", async () => {
    const r = await dualstackCheck({ host: "x", port: open.port }, LAB, fakeResolve([{ address: "127.0.0.1", family: 4 }]), undefined, none);
    expect(r.verdict).toBe("ipv4-only");
    expect(r.ipv4[0]!.result.ok).toBe(true);
    expect(r.notes[0]).toMatch(/IPv6-only networks/);
  });

  it("reports broken IPv6 when AAAA exists but refuses connections", async () => {
    const r = await dualstackCheck({ host: "x" }, LAB, both, by6(ok, refused));
    expect(r.verdict).toBe("ipv6-broken");
    expect(r.notes[0]).toMatch(/did not accept IPv6/);
  });

  it("says when this machine itself has no IPv6 route", async () => {
    const r = await dualstackCheck({ host: "x" }, LAB, both, by6(ok, noRoute));
    expect(r.verdict).toBe("ipv6-broken");
    expect(r.notes[0]).toMatch(/this machine has no IPv6 route/);
    expect(r.ipv6Untested).toBe(true);
    expect(formatDualstack(r)).toMatch(/could not be tested from this machine/);
  });

  it("finds AAAA records the system lookup hid (Windows without IPv6)", async () => {
    const v4only = fakeResolve([{ address: "192.0.2.10", family: 4 }]);
    const r = await dualstackCheck({ host: "x" }, LAB, v4only, by6(ok, noRoute), async () => ["2001:db8::10"]);
    expect(r.ipv6.map((x) => x.address)).toEqual(["2001:db8::10"]);
    expect(r.verdict).toBe("ipv6-broken");
    expect(r.ipv6Untested).toBe(true);
  });

  it("applies the public-address guard to AAAA records found that way", async () => {
    const strict = { ...LAB, allowPrivate: false };
    const v4only = async () => ({ host: "x", addresses: [{ address: "8.8.8.8", family: 4 as const }] });
    await expect(dualstackCheck({ host: "x" }, strict, v4only, ok, async () => ["::1"])).rejects.toThrow(/Refusing to probe/);
  });

  it("reports unreachable when nothing connects", async () => {
    const r = await dualstackCheck({ host: "x", port: shut }, LAB, fakeResolve([{ address: "127.0.0.1", family: 4 }]), undefined, none);
    expect(r.verdict).toBe("unreachable");
  });
});

describe("portCheck", () => {
  it("distinguishes open and closed ports", async () => {
    const r = await portCheck({ host: "x", ports: [open.port, shut] }, LAB, fakeResolve([{ address: "127.0.0.1", family: 4 }]));
    const byPort = Object.fromEntries(r.results.map((x) => [x.port, x.state]));
    expect(byPort[open.port]).toBe("open");
    expect(byPort[shut]).toBe("closed");
    expect(formatPorts(r)).toContain("🟢 open");
  });

  it("caps the number of ports so it can't be used as a scanner", async () => {
    await expect(portCheck({ host: "x", ports: Array.from({ length: 26 }, (_, i) => 1000 + i) }, LAB)).rejects.toThrow(/At most 25/);
  });

  it("rejects invalid ports", async () => {
    await expect(portCheck({ host: "x", ports: [0] }, LAB)).rejects.toThrow(/Invalid port/);
  });
});
