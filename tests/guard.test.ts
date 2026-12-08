import { describe, expect, it } from "vitest";
import { assertPublic, configFromEnv, nonPublicReason, normaliseHost, resolveTarget, TargetError } from "../src/guard.js";
import { LAB, PUBLIC_ONLY } from "./helpers.js";

describe("normaliseHost", () => {
  it.each([
    ["Example.COM", "example.com"],
    ["https://example.com/path?q=1", "example.com"],
    ["example.com:8443", "example.com"],
    ["[2001:db8::1]", "2001:db8::1"],
    ["2606:4700::1111", "2606:4700::1111"],
    ["example.com.", "example.com"],
  ])("%s → %s", (input, out) => expect(normaliseHost(input)).toBe(out));

  it.each(["", "bad host", "-x.com", "a..b", "x".repeat(300)])("rejects %j", (input) => {
    expect(() => normaliseHost(input)).toThrow(TargetError);
  });
});

describe("nonPublicReason", () => {
  it.each([
    "10.1.2.3", "172.16.0.1", "172.31.255.255", "192.168.1.1", "127.0.0.1", "169.254.169.254", "100.64.0.1", "0.0.0.0", "224.0.0.1",
    "::1", "::", "fe80::1", "fc00::1", "fd12:3456::1", "ff02::1", "::ffff:192.168.1.1", "::ffff:127.0.0.1", "2001:db8::1",
  ])("%s is not public", (ip) => expect(nonPublicReason(ip)).not.toBeNull());

  it.each(["8.8.8.8", "1.1.1.1", "172.32.0.1", "140.82.114.4", "2606:4700:4700::1111", "2a00:1450:4001::200e", "::ffff:8.8.8.8"])(
    "%s is public",
    (ip) => expect(nonPublicReason(ip)).toBeNull(),
  );
});

describe("resolveTarget", () => {
  it("refuses hosts that resolve to private addresses (DNS cannot smuggle them in)", async () => {
    const resolver = async () => [{ address: "93.184.215.14", family: 4 }, { address: "10.0.0.5", family: 4 }];
    await expect(resolveTarget("evil.example", PUBLIC_ONLY, resolver)).rejects.toThrow(/Refusing to probe evil\.example \(10\.0\.0\.5\)/);
  });

  it("refuses cloud metadata addresses", async () => {
    await expect(resolveTarget("169.254.169.254", PUBLIC_ONLY)).rejects.toThrow(/link-local/);
  });

  it("allows private targets when enabled", async () => {
    const r = await resolveTarget("127.0.0.1", LAB);
    expect(r.addresses).toEqual([{ address: "127.0.0.1", family: 4 }]);
  });

  it("explains NXDOMAIN", async () => {
    const resolver = async () => {
      throw Object.assign(new Error("x"), { code: "ENOTFOUND" });
    };
    await expect(resolveTarget("nope.example", PUBLIC_ONLY, resolver)).rejects.toThrow(/does not resolve/);
  });

  it("assertPublic is a no-op when private targets are allowed", () => {
    expect(() => assertPublic("x", ["10.0.0.1"], LAB)).not.toThrow();
  });
});

describe("configFromEnv", () => {
  it("parses env with safe bounds", () => {
    expect(configFromEnv({ DUALSTACK_ALLOW_PRIVATE: "true", DUALSTACK_TIMEOUT_MS: "3000" })).toEqual({ allowPrivate: true, timeoutMs: 3000 });
    expect(configFromEnv({ DUALSTACK_TIMEOUT_MS: "999999" })).toEqual({ allowPrivate: false, timeoutMs: 5000 });
  });
});
