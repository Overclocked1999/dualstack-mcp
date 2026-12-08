/**
 * Renders the Markdown subset the tools produce (headings, bold, code, tables,
 * lists) as coloured terminal output, so the CLI and the MCP server share one
 * formatter per tool.
 */

const ESC = "\x1b[";
export type Style = { color: boolean; width?: number };

const wrap = (on: string, off: string) => (s: string, st: Style) => (st.color ? `${ESC}${on}m${s}${ESC}${off}m` : s);
const bold = wrap("1", "22");
const dim = wrap("2", "22");
const cyan = wrap("36", "39");
const green = wrap("32", "39");
const yellow = wrap("33", "39");
const red = wrap("31", "39");

// Emoji and box/geometry glyphs: count as two columns where terminals draw them wide.
const WIDE = /[\u{1F300}-\u{1FAFF}\u{2600}-\u{27BF}\u{2B00}-\u{2BFF}]/u;

const VS16 = "\u{FE0F}";

export function displayWidth(s: string): number {
  // eslint-disable-next-line no-control-regex
  const chars = [...s.replace(/\x1b\[[0-9;]*m/g, "")];
  let w = 0;
  for (let i = 0; i < chars.length; i++) {
    const ch = chars[i]!;
    if (ch === VS16) continue;
    // A character followed by VS16 is drawn as a wide emoji (e.g. ℹ️, ⚠️).
    w += WIDE.test(ch) || chars[i + 1] === VS16 ? 2 : 1;
  }
  return w;
}

/** Word-wraps plain text to a display width. */
function wrapText(s: string, width: number): string[] {
  if (displayWidth(s) <= width) return [s];
  const out: string[] = [];
  let line = "";
  for (const word of s.split(" ")) {
    if (line && displayWidth(line) + 1 + displayWidth(word) > width) {
      out.push(line);
      line = word;
    } else line = line ? `${line} ${word}` : word;
  }
  if (line) out.push(line);
  return out;
}

function inline(s: string, st: Style): string {
  return s
    .replace(/\\\|/g, "|")
    .replace(/\*\*(.+?)\*\*/g, (_, x: string) => bold(colourGrade(x, st), st))
    .replace(/`([^`]+)`/g, (_, x: string) => cyan(x, st));
}

function colourGrade(s: string, st: Style): string {
  return s.replace(/\b(Grade|grade) (A\+|A|B|C|D|E|F)\b/, (_m, g: string, x: string) => `${g} ${(x.startsWith("A") ? green : x === "B" || x === "C" ? yellow : red)(x, st)}`);
}

function table(rawRows: string[][], st: Style): string[] {
  const cols = Math.max(...rawRows.map((r) => r.length));
  let rows = rawRows.map((r) => Array.from({ length: cols }, (_, i) => r[i] ?? ""));
  // Fit the table to the terminal by wrapping the last (free-text) column.
  const max = st.width ?? 100;
  const plain = (x: string) => x.replace(/\\\|/g, "|").replace(/\*\*|`/g, "");
  const fixed = rows.length ? Array.from({ length: cols - 1 }, (_, i) => Math.max(...rows.map((r) => displayWidth(plain(r[i]!))))) : [];
  const room = max - fixed.reduce((a, w) => a + w + 3, 0) - 4;
  if (room >= 20) {
    rows = rows.flatMap((r) => {
      const parts = wrapText(r[cols - 1]!, room);
      return parts.map((p, k) => (k === 0 ? [...r.slice(0, -1), p] : [...r.slice(0, -1).map(() => ""), p]));
    });
  }
  const cells = rows.map((r) => r.map((c) => inline(c, st)));
  const widths = Array.from({ length: cols }, (_, i) => Math.max(...cells.map((r) => displayWidth(r[i]!))));
  const empty = widths.map((w, i) => (w === 0 && cells.every((r) => !r[i]) ? i : -1)).filter((i) => i >= 0);
  const keep = (i: number) => !empty.includes(i);
  const line = (l: string, m: string, r: string) => dim(l + widths.filter((_, i) => keep(i)).map((w) => "─".repeat(w + 2)).join(m) + r, st);
  const fmt = (row: string[], header: boolean) =>
    dim("│", st) + row.map((c, i) => (keep(i) ? ` ${header ? bold(c, st) : c}${" ".repeat(widths[i]! - displayWidth(c))} ` : null)).filter((x) => x !== null).join(dim("│", st)) + dim("│", st);
  const out = [line("┌", "┬", "┐")];
  const headerIsBlank = cells[0]!.every((c) => !c.trim());
  cells.forEach((row, i) => {
    if (i === 0 && headerIsBlank) return;
    out.push(fmt(row, i === 0));
    if (i === 0) out.push(line("├", "┼", "┤"));
  });
  out.push(line("└", "┴", "┘"));
  return out;
}

export function renderMarkdown(md: string, st: Style): string {
  const out: string[] = [];
  const lines = md.split("\n");
  for (let i = 0; i < lines.length; i++) {
    const l = lines[i]!;
    if (l.startsWith("|")) {
      const rows: string[][] = [];
      while (i < lines.length && lines[i]!.startsWith("|")) {
        const raw = lines[i]!;
        if (!/^\|(\s*:?-+:?\s*\|)+$/.test(raw)) rows.push(raw.replace(/^\||\|$/g, "").split(/(?<!\\)\|/).map((c) => c.trim()));
        i++;
      }
      i--;
      out.push(...table(rows, st));
    } else if (l.startsWith("### ")) out.push(bold(l.slice(4), st));
    else if (l.startsWith("## ")) out.push(bold(cyan(l.slice(3), st), st));
    else if (/^- /.test(l)) out.push(`  • ${inline(l.slice(2), st)}`);
    else if (/^\d+\. /.test(l)) out.push(`  ${inline(l, st)}`);
    else out.push(inline(l, st));
  }
  return out.join("\n");
}
