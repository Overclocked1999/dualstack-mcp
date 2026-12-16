# dualstack-mcp

**Network and web security diagnostics for AI assistants.** Ask Claude, Cursor or any MCP client to *"check my site"* and get real answers about IPv4/IPv6 reachability, TLS certificates, security headers, email authentication, DNS and open ports, with a grade and a prioritised list of fixes.

It also works as a plain CLI, including in CI pipelines.
[![M8ven Score](https://m8ven.ai/badge/mcp/overclocked1999-dualstack-mcp-kgjh3u?v=42bb0d8192c7128c29e002a5089b6f57)](https://m8ven.ai/mcp/overclocked1999-dualstack-mcp-kgjh3u?s=readme)
[![CI](https://github.com/Overclocked1999/dualstack-mcp/actions/workflows/ci.yml/badge.svg)](https://github.com/Overclocked1999/dualstack-mcp/actions/workflows/ci.yml)
[![npm](https://img.shields.io/npm/v/dualstack-mcp.svg)](https://www.npmjs.com/package/dualstack-mcp)
[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)
![Node 20+](https://img.shields.io/badge/node-%3E%3D20-brightgreen)

![dualstack-mcp running a security headers audit inside the MCP Inspector](docs/screenshots/inspector.png)

---

## Why this one

- **Seven focused, read-only tools** an assistant can chain: one call for a full site audit, or individual checks when it needs detail.
- **Safe by default.** An assistant can be manipulated by a web page or file it reads (prompt injection). dualstack-mcp refuses private, loopback, link-local and cloud-metadata addresses unless you opt in, and enforces this **at connection time on every hop**, so DNS rebinding and redirects can't sneak past it.
- **Honest results.** "IPv6 is broken" and "this machine has no IPv6 route" are reported differently. A domain that doesn't exist is an error, not a list of missing records.
- **Readable for models and humans.** Every tool returns a Markdown report *and* structured JSON (`structuredContent`).
- **No dependencies beyond the MCP SDK.** Everything uses Node's built-in `dns`, `net`, `tls` and `http`.

## Tools

| Tool | What it checks |
|---|---|
| `site_audit` | Everything below for one host, combined into an overall grade with the top fixes. The best first call. |
| `dualstack_check` | Resolves A and AAAA records and opens a TCP connection to each address: dual-stack, IPv4-only, IPv6-only or broken IPv6. |
| `tls_inspect` | Certificate trust, hostname coverage, expiry, chain, key type, TLS version, cipher and ALPN. |
| `http_headers_audit` | Grades HSTS, CSP, X-Frame-Options, X-Content-Type-Options, Referrer-Policy, Permissions-Policy, cookie flags, version leaks and the HTTP→HTTPS redirect, A+ to F. Also reports HTTP/3 and `security.txt`. |
| `email_security` | MX, SPF (including the 10-lookup limit), DMARC policy and reporting, MTA-STS, TLS-RPT, DKIM and BIMI. |
| `dns_lookup` | A, AAAA, CNAME, MX, TXT, NS, SOA, CAA, SRV or PTR, via the system resolver, Cloudflare, Google, Quad9 or a server you name. |
| `port_check` | Up to 25 TCP ports. Flags databases, caches and remote desktop exposed to the internet. |

See [docs/examples.md](docs/examples.md) for an example prompt and output for each tool.

### Prompts

Clients that support MCP prompts show these as ready-made starting points:

| Prompt | Does |
|---|---|
| `audit-site` | Full audit of a website, explained in plain English with the most important fix first |
| `check-email-setup` | SPF, DMARC and DKIM check, with the exact DNS records to add or change |
| `ipv6-readiness` | Checks a list of hosts for IPv6-only users and summarises what's missing |

## Setup

Requires Node.js 20 or newer. Nothing to install globally: clients run it with `npx`.

**Claude Code**

```bash
claude mcp add dualstack -- npx -y dualstack-mcp
```

**Claude Desktop**: add this to `claude_desktop_config.json` (Settings → Developer → Edit Config), then restart:

```json
{
  "mcpServers": {
    "dualstack": {
      "command": "npx",
      "args": ["-y", "dualstack-mcp"]
    }
  }
}
```

**Cursor**: the same block goes in `~/.cursor/mcp.json`. **VS Code**: add it under `"servers"` in `.vscode/mcp.json`, with `"type": "stdio"`.

Then ask things like:

> Audit dualstack.work.gd and tell me what to fix first.
> Does my mail domain have SPF and DMARC set up properly?
> Is api.example.com reachable over IPv6?
> When does the certificate on example.org expire?

### Options

| Environment variable | Default | |
|---|---|---|
| `DUALSTACK_ALLOW_PRIVATE` | off | Set to `1` to allow private, loopback and link-local targets (your home lab or office network). |
| `DUALSTACK_TIMEOUT_MS` | `5000` | Timeout per network operation, 500–60000. |

In a client config, put them in an `"env": { ... }` block next to `"args"`.

## CLI

The same checks work straight from a terminal:

```bash
npx dualstack-mcp audit   example.com
npx dualstack-mcp check   example.com             # IPv4/IPv6
npx dualstack-mcp tls     example.com
npx dualstack-mcp headers http://example.com
npx dualstack-mcp email   example.com --selector google
npx dualstack-mcp dns     example.com --type A,AAAA,MX --resolver cloudflare
npx dualstack-mcp ports   example.com --ports 22,80,443
```

Add `--json` for machine-readable output.

### GitHub Action

Audit your sites on every push and on a schedule. The step fails if a site drops below the grade you set, and the job summary shows every grade and the top fixes:

```yaml
# .github/workflows/site-audit.yml
name: Site audit
on:
  push:
    branches: [main]
  schedule:
    - cron: "0 6 * * 1" # every Monday
jobs:
  audit:
    runs-on: ubuntu-latest
    steps:
      - uses: Overclocked1999/dualstack-mcp@v0.5.0
        with:
          targets: |
            example.com
            www.example.com
          fail-under: B
```

| Input | Description |
|---|---|
| `targets` | Hostnames or URLs, separated by spaces, commas or new lines. Required. |
| `fail-under` | Fail below this score (0-100) or grade (`A+` to `F`). Empty: report only. |
| `version` | dualstack-mcp version from npm. Defaults to the action's tag. |
| `resolver` | DNS resolver for DNS-based checks: `system`, `cloudflare`, `google`, `quad9` or an IP. |
| `timeout` | Network timeout per operation, in ms. |

Outputs: `score` and `grade` of the lowest-scoring target, and `results` as JSON.

### Other CI systems

`--fail-under` exits with code 2 when a score drops below a threshold (a number or a grade such as `B`), so any pipeline can catch a missing header or a weakened DMARC policy before it ships:

```yaml
- run: npx -y dualstack-mcp audit example.com --fail-under B
- run: npx -y dualstack-mcp email example.com --fail-under 70
```

## Home network probes

[dualstack-probe](https://github.com/Overclocked1999/dualstack-probe) is ESP32 firmware that checks IPv4/IPv6 reachability from **inside** your own network, every minute. Point dualstack-mcp at your probes and your assistant can answer *"is IPv6 working at home right now?"*:

```json
"env": { "DUALSTACK_PROBES": "home=http://homelab-probe.local,office=http://10.0.0.20" }
```

This adds a `probe_status` tool, and `dualstack-mcp probe [name]` on the command line. Probes live on your LAN, so this tool is the one exception to the public-address rule, and only for the exact URLs you list: the assistant picks a probe by name and can't supply an address. Redirects are not followed and answers must be a valid probe status document.

## Screenshots

The screenshots below were captured against local demo servers and a demo DNS zone (`acme.test`), so they show every kind of finding without pointing at anyone's real site.

| Security headers | TLS certificate |
|---|---|
| ![Headers audit grading a site D](docs/screenshots/headers.png) | ![TLS inspection of an expired certificate](docs/screenshots/tls.png) |

| Email security | DNS lookup |
|---|---|
| ![Email security report](docs/screenshots/email.png) | ![DNS records table](docs/screenshots/dns.png) |

![Port check flagging exposed PostgreSQL and Redis](docs/screenshots/ports.png)

## Security model

dualstack-mcp is a diagnostic tool that makes ordinary client connections, the same as a browser, `dig` or `openssl s_client`.

- Targets must resolve **only** to public addresses unless `DUALSTACK_ALLOW_PRIVATE=1`. Blocked ranges include RFC 1918, loopback, link-local (including `169.254.169.254` cloud metadata), carrier-grade NAT, unique-local IPv6 and IPv4-mapped forms of all of these.
- HTTP requests resolve and check the address on **every connection, including each redirect**, with connection reuse disabled, so a hostname can't pass the check and then point somewhere else.
- `port_check` accepts at most 25 explicit ports per call. It is a reachability check, not a scanner. Only check hosts you own or are authorised to test.
- All tools are annotated `readOnlyHint: true`. Nothing is written, sent or stored.

Found a problem? See [SECURITY.md](SECURITY.md).

## Development

```bash
git clone https://github.com/Overclocked1999/dualstack-mcp.git
cd dualstack-mcp
npm install
npm run check        # lint + typecheck + tests
npm run build
npm run dev -- audit example.com
```

The tests run against real local TCP, HTTP and HTTPS servers (with throwaway test certificates) and an injected DNS resolver, so they need no internet access. The suite includes an end-to-end MCP client/server test.

## Contributing

New checks are very welcome, and most are small, self-contained additions to one file in `src/tools/`. See [CONTRIBUTING.md](CONTRIBUTING.md). Ideas on the roadmap:

- DNSSEC validation status
- OCSP stapling and certificate transparency
- Checking every A/AAAA address in `tls_inspect`, not just the first
- Streamable HTTP transport for remote use

## License

MIT © Overclocked1999
