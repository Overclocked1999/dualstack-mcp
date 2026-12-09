import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js";
import { readFileSync } from "node:fs";
import { createServer } from "../src/server.js";
import { VERSION } from "../src/version.js";
import { LAB, PUBLIC_ONLY, tcpServer } from "./helpers.js";

async function connect(cfg = LAB) {
  const [a, b] = InMemoryTransport.createLinkedPair();
  const server = createServer(cfg);
  const client = new Client({ name: "test", version: "0" });
  await Promise.all([server.connect(a), client.connect(b)]);
  return client;
}

let open: Awaited<ReturnType<typeof tcpServer>>;
beforeAll(async () => (open = await tcpServer()));
afterAll(() => open.close());

describe("MCP server", () => {
  it("lists every tool as read-only with a description", async () => {
    const client = await connect();
    const { tools } = await client.listTools();
    expect(tools.map((t) => t.name).sort()).toEqual(["dns_lookup", "dualstack_check", "email_security", "http_headers_audit", "port_check", "site_audit", "tls_inspect"]);
    for (const t of tools) {
      expect(t.annotations?.readOnlyHint).toBe(true);
      expect(t.description!.length).toBeGreaterThan(40);
    }
  });

  it("runs a tool end to end and returns text plus structured content", async () => {
    const client = await connect();
    const r = await client.callTool({ name: "port_check", arguments: { host: "127.0.0.1", ports: [open.port] } });
    expect(r.isError).toBeFalsy();
    expect((r.content as { text: string }[])[0]!.text).toContain("open");
    expect((r.structuredContent as { results: { state: string }[] }).results[0]!.state).toBe("open");
  });

  it("returns a readable error result instead of crashing", async () => {
    const client = await connect(PUBLIC_ONLY);
    const r = await client.callTool({ name: "tls_inspect", arguments: { host: "127.0.0.1" } });
    expect(r.isError).toBe(true);
    expect((r.content as { text: string }[])[0]!.text).toMatch(/Refusing to probe/);
  });

  it("validates input with the schema", async () => {
    const client = await connect();
    const r = await client.callTool({ name: "port_check", arguments: { host: "x", ports: [70000] } }).catch((e: Error) => ({ isError: true, content: [{ text: e.message }] }));
    expect(r.isError).toBe(true);
  });

  it("offers prompts that guide the model to the right tools", async () => {
    const client = await connect();
    const { prompts } = await client.listPrompts();
    expect(prompts.map((p) => p.name).sort()).toEqual(["audit-site", "check-email-setup", "ipv6-readiness"]);
    const p = await client.getPrompt({ name: "audit-site", arguments: { host: "example.com" } });
    expect((p.messages[0]!.content as { text: string }).text).toMatch(/site_audit on example\.com/);
  });

  it("reports the package version", () => {
    const pkg = JSON.parse(readFileSync(new URL("../package.json", import.meta.url), "utf8"));
    expect(VERSION).toBe(pkg.version);
  });
});

describe("registry metadata", () => {
  it("keeps server.json, package.json and VERSION in step", () => {
    const pkg = JSON.parse(readFileSync(new URL("../package.json", import.meta.url), "utf8"));
    const srv = JSON.parse(readFileSync(new URL("../server.json", import.meta.url), "utf8"));
    expect(srv.name).toBe(pkg.mcpName);
    expect(srv.version).toBe(pkg.version);
    expect(srv.packages[0].identifier).toBe(pkg.name);
    expect(srv.packages[0].version).toBe(VERSION);
  });
});

describe("server.json", () => {
  it("meets the MCP Registry limits and matches package.json", () => {
    const server = JSON.parse(readFileSync(new URL("../server.json", import.meta.url), "utf8"));
    const pkg = JSON.parse(readFileSync(new URL("../package.json", import.meta.url), "utf8"));
    expect(server.description.length).toBeLessThanOrEqual(100);
    expect(server.name).toBe(pkg.mcpName);
    expect(server.version).toBe(pkg.version);
    expect(server.packages[0].version).toBe(pkg.version);
  });
});
