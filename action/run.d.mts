export type ExecResult = { code: number; stdout: string; stderr: string };
export type Exec = (cmd: string, args: string[]) => Promise<ExecResult>;
export type AuditSummary = { host: string; score: number; grade: string; areas: { area: string; score: number; summary: string }[]; fixes: string[] };
export type TargetResult = { target: string; audit?: AuditSummary; error?: string };
export function parseTargets(raw: unknown): string[];
export function minScore(raw: unknown): number | null;
export function packageSpec(version: unknown, actionRef: unknown): string;
export function summary(results: TargetResult[], threshold: number | null): string;
export function run(env?: Record<string, string | undefined>, exec?: Exec, log?: { log: (s: string) => void }): Promise<number>;
