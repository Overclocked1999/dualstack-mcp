import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { Writable } from "node:stream";
import { main } from "../src/cli.js";
import { displayWidth, renderMarkdown } from "../src/terminal.js";
import { tcpServer } from "./helpers.js";

function sink() {
  let text = "";
  const w = new Writable({ write(chunk, _e, cb) { text += chunk.toString(); cb(); } });
  return { w: w as NodeJS.WritableStream, text: () => text };
}

let open: Awaited<ReturnType<typeof tcpServer>>;
beforeAll(async () => (open = await tcpServer()));
afterAll(() => open.close());

describe("cli", () => {
  it("prints version and help", async () => {
    const o = sink();
    expect(await main(["--version"], o.w)).toBe(0);
    expect(o.text().trim()).toMatch(/^\d+\.\d+\.\d+$/);
    const h = sink();
    await main(["--help"], h.w);
    expect(h.text()).toContain("dualstack-mcp audit");
  });

  it("runs a command and renders a table", async () => {
    const o = sink();
    const code = await main(["ports", "127.0.0.1", "--ports", String(open.port), "--allow-private"], o.w);
    expect(code).toBe(0);
    expect(o.text()).toMatch(/┌.*┐/);
    expect(o.text()).toContain("open");
  });

  it("prints JSON with --json", async () => {
    const o = sink();
    await main(["ports", "127.0.0.1", "--ports", String(open.port), "--allow-private", "--json"], o.w);
    expect(JSON.parse(o.text()).results[0].state).toBe("open");
  });

  it("refuses private targets unless allowed", async () => {
    await expect(main(["tls", "127.0.0.1"], sink().w)).rejects.toThrow(/Refusing to probe/);
  });

  it("rejects bad input clearly", async () => {
    await expect(main(["dns", "example.com", "--type", "BOGUS"], sink().w)).rejects.toThrow(/Unknown record type/);
    await expect(main(["frobnicate", "x"], sink().w)).rejects.toThrow(/Unknown command/);
    await expect(main(["tls"], sink().w)).rejects.toThrow(/needs a target/);
  });
});

describe("renderMarkdown", () => {
  it("treats a blank header row as no header", () => {
    const text = renderMarkdown("| | |\n|---|---|\n| Subject | x |\n| Issuer | y |", { color: false });
    expect(text.split("\n")).toHaveLength(4); // top, two rows, bottom: no header separator
  });

  it("aligns table columns including emoji", () => {
    const text = renderMarkdown("| A | B |\n|---|---|\n| ✅ | x |\n| long | y |", { color: false });
    const widths = text.split("\n").map(displayWidth);
    expect(new Set(widths).size).toBe(1);
  });

  it("accepts a grade or a score for --fail-under", async () => {
    const { minScore } = await import("../src/cli.js");
    expect(minScore("B")).toBe(70);
    expect(minScore("a+")).toBe(95);
    expect(minScore("62")).toBe(62);
    expect(() => minScore("G")).toThrow(/grade/);
    expect(() => minScore("101")).toThrow(/0 to 100/);
  });
});
