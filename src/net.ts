import { Socket } from "node:net";

export type ConnectResult =
  | { ok: true; ms: number }
  | { ok: false; state: "closed" | "filtered" | "unreachable" | "error"; error: string; ms: number };

/** Opens a TCP connection to an already-validated IP and closes it immediately. */
export function tcpConnect(address: string, port: number, timeoutMs: number): Promise<ConnectResult> {
  return new Promise((resolve) => {
    const start = performance.now();
    const socket = new Socket();
    let done = false;
    const finish = (r: ConnectResult) => {
      if (done) return;
      done = true;
      socket.destroy();
      resolve(r);
    };
    const elapsed = () => Math.round(performance.now() - start);
    socket.setTimeout(timeoutMs);
    socket.once("connect", () => finish({ ok: true, ms: elapsed() }));
    socket.once("timeout", () => finish({ ok: false, state: "filtered", error: `no answer within ${timeoutMs} ms`, ms: elapsed() }));
    socket.once("error", (err: NodeJS.ErrnoException) => {
      const code = err.code ?? "ERROR";
      const state = code === "ECONNREFUSED" ? "closed" : code === "ENETUNREACH" || code === "EHOSTUNREACH" || code === "EADDRNOTAVAIL" ? "unreachable" : "error";
      finish({ ok: false, state, error: code, ms: elapsed() });
    });
    socket.connect({ host: address, port });
  });
}

/** Runs async jobs with a concurrency cap, preserving order. */
export async function pool<T, R>(items: T[], limit: number, fn: (item: T) => Promise<R>): Promise<R[]> {
  const out: R[] = new Array(items.length);
  let next = 0;
  async function worker() {
    while (next < items.length) {
      const i = next++;
      out[i] = await fn(items[i]!);
    }
  }
  await Promise.all(Array.from({ length: Math.min(limit, items.length) }, worker));
  return out;
}
