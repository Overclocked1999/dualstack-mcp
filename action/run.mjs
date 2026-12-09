// GitHub Action runner for dualstack-mcp.
//
// Audits each target with the dualstack-mcp CLI, writes a report to the job
// summary, sets outputs, and fails the step if any target is below the
// threshold. No dependencies: it only needs Node and npx on the runner.

import { execFile } from "node:child_process";
import { appendFileSync } from "node:fs";
import { pathToFileURL } from "node:url";

const GRADE_MIN = { "A+": 95, A: 85, B: 70, C: 55, D: 40, E: 25, F: 0 };
const ICON = { "A+": "🟢", A: "🟢", B: "🟢", C: "🟡", D: "🟠", E: "🔴", F: "🔴" };

export function parseTargets(raw) {
  const targets = [...new Set(String(raw ?? "").split(/[\s,]+/).map((t) => t.trim()).filter(Boolean))];
  // Hostnames, IPs and simple URLs only: nothing a shell could interpret.
  for (const t of targets) if (!/^[\w.:/[\]-]+$/.test(t)) throw new Error(`"${t}" is not a hostname or URL.`);
  return targets;
}

export function minScore(raw) {
  const v = String(raw ?? "").trim();
  if (!v) return null;
  const g = GRADE_MIN[v.toUpperCase()];
  if (g !== undefined) return g;
  const n = Number(v);
  if (!Number.isFinite(n) || n < 0 || n > 100) throw new Error(`fail-under must be a score from 0 to 100 or a grade (A+, A, B, C, D, E, F), not "${v}".`);
  return n;
}

/** Version to run: the input if given, else the action's own tag (v1.2.3 → 1.2.3), else latest. */
export function packageSpec(version, actionRef) {
  const v = String(version ?? "").trim() || /^v?(\d+\.\d+\.\d+.*)$/.exec(String(actionRef ?? ""))?.[1] || "latest";
  if (!/^[\w.+-]+$/.test(v)) throw new Error(`Invalid version "${v}".`);
  return `dualstack-mcp@${v}`;
}

const esc = (s) => String(s).replace(/\|/g, "\\|").replace(/\r?\n/g, " ");

export function summary(results, threshold) {
  const lines = ["## dualstack-mcp site audit", ""];
  lines.push("| Target | Grade | Score | IPv4/IPv6 | TLS | Headers | Email | CAA |", "|---|---|---|---|---|---|---|---|");
  for (const r of results) {
    if (r.error) {
      lines.push(`| \`${esc(r.target)}\` | ⚠️ error | | | | | | |`);
      continue;
    }
    const area = (name) => r.audit.areas.find((a) => a.area === name)?.score ?? "–";
    lines.push(
      `| \`${esc(r.audit.host)}\` | ${ICON[r.audit.grade] ?? ""} **${r.audit.grade}** | ${r.audit.score} | ${area("IPv4/IPv6")} | ${area("TLS")} | ${area("Security headers")} | ${area("Email")} | ${area("CAA")} |`,
    );
  }
  if (threshold !== null) lines.push("", `Minimum required score: **${threshold}**.`);
  for (const r of results) {
    lines.push("", `### ${esc(r.target)}`, "");
    if (r.error) lines.push(`Audit failed: ${esc(r.error)}`);
    else if (!r.audit.fixes.length) lines.push("No fixes needed.");
    else lines.push("Top fixes:", "", ...r.audit.fixes.map((f, i) => `${i + 1}. ${esc(f)}`));
  }
  return `${lines.join("\n")}\n`;
}

function runCli(cmd, args) {
  return new Promise((resolve) => {
    execFile(cmd, args, { maxBuffer: 16 * 1024 * 1024, shell: process.platform === "win32" }, (err, stdout, stderr) => {
      resolve({ code: err ? (typeof err.code === "number" ? err.code : 1) : 0, stdout, stderr });
    });
  });
}

export async function run(env = process.env, exec = runCli, log = console) {
  const targets = parseTargets(env.INPUT_TARGETS);
  if (!targets.length) throw new Error("The targets input is empty. Give one or more hostnames, e.g. targets: example.com");
  const threshold = minScore(env.INPUT_FAIL_UNDER);
  const base = env.DUALSTACK_BIN ? ["node", [env.DUALSTACK_BIN]] : ["npx", ["--yes", packageSpec(env.INPUT_VERSION, env.GITHUB_ACTION_REF)]];
  const extra = [];
  if (env.INPUT_RESOLVER) extra.push("--resolver", env.INPUT_RESOLVER);
  if (env.INPUT_TIMEOUT) extra.push("--timeout", env.INPUT_TIMEOUT);

  const results = [];
  for (const target of targets) {
    const { code, stdout, stderr } = await exec(base[0], [...base[1], "audit", target, "--json", ...extra]);
    try {
      if (code !== 0) throw new Error(stderr.trim().split("\n").pop() || `exit code ${code}`);
      results.push({ target, audit: JSON.parse(stdout) });
    } catch (e) {
      results.push({ target, error: e instanceof SyntaxError ? "could not read the audit output" : e.message });
    }
  }

  const ok = results.filter((r) => r.audit);
  const lowest = ok.length ? ok.reduce((a, b) => (b.audit.score < a.audit.score ? b : a)) : null;
  const failing = results.filter((r) => r.error || (threshold !== null && r.audit.score < threshold));

  const md = summary(results, threshold);
  if (env.GITHUB_STEP_SUMMARY) appendFileSync(env.GITHUB_STEP_SUMMARY, md);
  if (env.GITHUB_OUTPUT) {
    appendFileSync(
      env.GITHUB_OUTPUT,
      `score=${lowest ? lowest.audit.score : ""}\ngrade=${lowest ? lowest.audit.grade : ""}\nresults<<__DUALSTACK__\n${JSON.stringify(results.map((r) => (r.audit ? { target: r.target, score: r.audit.score, grade: r.audit.grade, fixes: r.audit.fixes } : r)))}\n__DUALSTACK__\n`,
    );
  }

  for (const r of results) {
    if (r.error) log.log(`::error title=dualstack-mcp::${r.target}: audit failed: ${r.error}`);
    else {
      log.log(`${r.target}: grade ${r.audit.grade} (${r.audit.score}/100)`);
      if (threshold !== null && r.audit.score < threshold) log.log(`::error title=dualstack-mcp::${r.target} scored ${r.audit.score}, below the required ${threshold}. Top fix: ${r.audit.fixes[0] ?? "see the job summary"}`);
      else for (const f of r.audit.fixes.slice(0, 3)) log.log(`::warning title=dualstack-mcp ${r.target}::${f}`);
    }
  }
  return failing.length ? 1 : 0;
}

if (import.meta.url === pathToFileURL(process.argv[1] ?? "").href) {
  run().then(
    (code) => process.exit(code),
    (err) => {
      console.log(`::error title=dualstack-mcp::${err.message}`);
      process.exit(1);
    },
  );
}
