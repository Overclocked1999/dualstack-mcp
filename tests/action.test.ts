import { mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { minScore, packageSpec, parseTargets, run, type Exec } from "../action/run.mjs";

const audit = (host: string, score: number, grade: string, fixes: string[] = []) => ({
  host,
  score,
  grade,
  fixes,
  areas: [
    { area: "IPv4/IPv6", score: 100, summary: "dual-stack" },
    { area: "TLS", score: 100, summary: "ok" },
    { area: "Security headers", score: 40, summary: "grade D" },
    { area: "Email", score: 90, summary: "grade A" },
    { area: "CAA", score: 80, summary: "none" },
  ],
});

/** Fake CLI: answers per target, and records how it was called. */
function fakeCli(answers: Record<string, { code?: number; stdout?: string; stderr?: string }>) {
  const calls: string[][] = [];
  const exec: Exec = async (cmd, args) => {
    calls.push([cmd, ...args]);
    const a = answers[args[args.indexOf("audit") + 1]!] ?? { code: 1, stderr: "unknown target" };
    return { code: a.code ?? 0, stdout: a.stdout ?? "", stderr: a.stderr ?? "" };
  };
  return { exec, calls };
}

function files() {
  const dir = mkdtempSync(join(tmpdir(), "dsaction-"));
  const summary = join(dir, "summary.md");
  const output = join(dir, "output");
  writeFileSync(summary, "");
  writeFileSync(output, "");
  return { summary, output, read: () => ({ summary: readFileSync(summary, "utf8"), output: readFileSync(output, "utf8") }) };
}

const quiet = { log: () => {} };

describe("action inputs", () => {
  it("parses targets from spaces, commas and new lines, without duplicates", () => {
    expect(parseTargets("a.com, b.com\nc.com  a.com")).toEqual(["a.com", "b.com", "c.com"]);
  });

  it("rejects targets a shell could interpret", () => {
    expect(() => parseTargets("example.com;rm -rf /")).toThrow(/not a hostname/);
    expect(() => parseTargets("$(whoami).example.com")).toThrow(/not a hostname/);
  });

  it("accepts a grade or a score as the threshold", () => {
    expect(minScore("")).toBeNull();
    expect(minScore("B")).toBe(70);
    expect(minScore("60")).toBe(60);
    expect(() => minScore("Z")).toThrow(/grade/);
  });

  it("runs the version of the action's tag unless one is given", () => {
    expect(packageSpec("", "v0.5.0")).toBe("dualstack-mcp@0.5.0");
    expect(packageSpec("", "main")).toBe("dualstack-mcp@latest");
    expect(packageSpec("0.4.0", "v0.5.0")).toBe("dualstack-mcp@0.4.0");
    expect(() => packageSpec("1.0.0; echo hi", "")).toThrow(/Invalid version/);
  });
});

describe("action run", () => {
  it("writes a summary and outputs, and passes when every target meets the threshold", async () => {
    const f = files();
    const cli = fakeCli({ "good.example": { stdout: JSON.stringify(audit("good.example", 88, "A")) } });
    const code = await run({ INPUT_TARGETS: "good.example", INPUT_FAIL_UNDER: "B", GITHUB_ACTION_REF: "v0.5.0", GITHUB_STEP_SUMMARY: f.summary, GITHUB_OUTPUT: f.output }, cli.exec, quiet);
    expect(code).toBe(0);
    expect(cli.calls[0]).toEqual(["npx", "--yes", "dualstack-mcp@0.5.0", "audit", "good.example", "--json"]);
    const { summary, output } = f.read();
    expect(summary).toContain("| `good.example` | 🟢 **A** | 88 |");
    expect(output).toContain("score=88\ngrade=A\n");
  });

  it("fails below the threshold, reports the lowest score and lists fixes", async () => {
    const f = files();
    const cli = fakeCli({
      "a.example": { stdout: JSON.stringify(audit("a.example", 90, "A")) },
      "b.example": { stdout: JSON.stringify(audit("b.example", 36, "E", ["Certificate is not trusted."])) },
    });
    const lines: string[] = [];
    const code = await run({ INPUT_TARGETS: "a.example b.example", INPUT_FAIL_UNDER: "70", GITHUB_STEP_SUMMARY: f.summary, GITHUB_OUTPUT: f.output }, cli.exec, { log: (s) => lines.push(s) });
    expect(code).toBe(1);
    expect(f.read().output).toContain("score=36\ngrade=E\n");
    expect(f.read().summary).toContain("1. Certificate is not trusted.");
    expect(lines.join("\n")).toMatch(/::error title=dualstack-mcp::b\.example scored 36, below the required 70/);
  });

  it("only reports when no threshold is set", async () => {
    const cli = fakeCli({ "low.example": { stdout: JSON.stringify(audit("low.example", 10, "F")) } });
    expect(await run({ INPUT_TARGETS: "low.example" }, cli.exec, quiet)).toBe(0);
  });

  it("fails and explains when the audit itself fails", async () => {
    const f = files();
    const cli = fakeCli({ "nx.example": { code: 1, stderr: "Error: nx.example does not resolve (no such domain)." } });
    const lines: string[] = [];
    expect(await run({ INPUT_TARGETS: "nx.example", GITHUB_STEP_SUMMARY: f.summary }, cli.exec, { log: (s) => lines.push(s) })).toBe(1);
    expect(lines[0]).toContain("does not resolve");
    expect(f.read().summary).toContain("Audit failed: Error: nx.example does not resolve");
  });

  it("passes resolver and timeout through, and can run a local build", async () => {
    const cli = fakeCli({ "x.example": { stdout: JSON.stringify(audit("x.example", 90, "A")) } });
    await run({ INPUT_TARGETS: "x.example", INPUT_RESOLVER: "cloudflare", INPUT_TIMEOUT: "8000", DUALSTACK_BIN: "dist/bin.js" }, cli.exec, quiet);
    expect(cli.calls[0]).toEqual(["node", "dist/bin.js", "audit", "x.example", "--json", "--resolver", "cloudflare", "--timeout", "8000"]);
  });
});
