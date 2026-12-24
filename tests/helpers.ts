import { createServer as createHttpServer, type Server as HttpServer, type IncomingMessage, type ServerResponse } from "node:http";
import { createServer as createHttpsServer } from "node:https";
import { createServer as createNetServer, type Server as NetServer } from "node:net";
import { readFileSync } from "node:fs";
import type { AddressInfo } from "node:net";
import type { Config, ResolvedTarget } from "../src/guard.js";

export const LAB: Config = { allowPrivate: true, timeoutMs: 2000 };
export const PUBLIC_ONLY: Config = { allowPrivate: false, timeoutMs: 2000 };

export const fixture = (name: string) => readFileSync(new URL(`./fixtures/${name}`, import.meta.url));

export async function listen<T extends HttpServer | NetServer>(server: T): Promise<{ server: T; port: number; close: () => Promise<void> }> {
  await new Promise<void>((r) => server.listen(0, "127.0.0.1", () => r()));
  const port = (server.address() as AddressInfo).port;
  return { server, port, close: () => new Promise((r) => server.close(() => r())) };
}

export const httpServer = (h: (req: IncomingMessage, res: ServerResponse) => void) => listen(createHttpServer(h));
export const httpsServer = (
  cert: "localhost" | "expired",
  h: (req: IncomingMessage, res: ServerResponse) => void,
  options: { stapleOcsp?: boolean } = {},
) => {
  const server = createHttpsServer({ key: fixture(`${cert}.key`), cert: fixture(`${cert}.crt`), ALPNProtocols: ["h2", "http/1.1"] }, h);
  if (options.stapleOcsp) {
    server.on("OCSPRequest", (_certificate, _issuer, callback) => {
      callback(null, Buffer.from("dummy OCSP response"));
    });
  }
  return listen(server);
};
export const tcpServer = () => listen(createNetServer((s) => s.end()));

/** A resolver that maps any name to fixed addresses, for tools that take one. */
export const fakeResolve =
  (addresses: ResolvedTarget["addresses"], host = "test.example") =>
  async (): Promise<ResolvedTarget> => ({ host, addresses });

/** A port on 127.0.0.1 that is guaranteed closed. */
export async function closedPort(): Promise<number> {
  const s = await tcpServer();
  await s.close();
  return s.port;
}
