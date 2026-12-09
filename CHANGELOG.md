# Changelog

## 0.5.0

- GitHub Action: `uses: Overclocked1999/dualstack-mcp@v0.5.0` audits one or more sites, writes grades and top fixes to the job summary, sets `score`, `grade` and `results` outputs, and fails below a chosen score or grade
- `probe_status` tool and `probe` command: read live IPv4/IPv6 results from [dualstack-probe](https://github.com/Overclocked1999/dualstack-probe) ESP32 devices on your own network, listed in `DUALSTACK_PROBES` (only those URLs are ever contacted)
- `--fail-under` accepts a grade (`--fail-under B`) as well as a score
- Audit: checks that could not run at all (for example targets refused by the public-address guard) are now listed first in the fixes, grouped by reason, instead of only lowering the score

## 0.4.1

- Dual-stack check: on machines without IPv6 (Windows hides AAAA records from the system lookup there), AAAA records are now read from DNS directly, and the audit reports IPv6 as untested instead of "no AAAA records"
- CAA: records from Node versions that add a `type` field showed as `0 type "CAA"`; the real tag and value are shown again
- TLS: when every address serves the same bad certificate, the problem is reported once instead of once per address

## 0.4.0

- `tls_inspect` checks up to 4 resolved addresses (IPv4 and IPv6) and reports any that serve a different, expired or untrusted certificate (#5, thanks @userisaziz)
- Docs: an example prompt and output for every tool in `docs/examples.md` (#6, thanks @userisaziz)

## 0.3.1

- Ready for the official MCP Registry: `server.json` and `mcpName`; the release workflow publishes the registry entry after npm

## 0.3.0

- MCP prompts: `audit-site`, `check-email-setup` and `ipv6-readiness` give clients one-click starting points that use the right tools
- `http_headers_audit` reports HTTP/3 support (Alt-Svc) and a valid, unexpired `security.txt` (RFC 9116)

## 0.2.0

- New `site_audit` tool: one call runs reachability, TLS, headers, email and CAA checks and returns an overall grade with the top fixes
- New `email_security` tool: MX, SPF (with the 10-lookup limit), DMARC, MTA-STS, TLS-RPT, DKIM and BIMI
- CLI: `audit`, `check`, `dns`, `tls`, `headers`, `email` and `ports` commands with coloured tables, `--json`, and `--fail-under` for CI
- DNS lookups can use a specific server (`9.9.9.9`, `203.0.113.53:5353`), with the same public-address rule
- A domain that does not exist is reported as an error instead of as missing SPF/DMARC
- Open-port warnings no longer claim internet exposure for private hosts
- README with setup for Claude Code, Claude Desktop, Cursor and VS Code, contributing guide, security policy and release workflow

## 0.1.0

First release.

- MCP server on stdio with five read-only tools: `dns_lookup`, `dualstack_check`, `tls_inspect`, `http_headers_audit`, `port_check`
- Public-targets-only by default: private, loopback, link-local and cloud-metadata addresses are refused, checked at connection time (including every redirect hop) so DNS rebinding can't slip through
- Text output for the model plus structured JSON in `structuredContent`
- Unit and end-to-end tests against local TCP, HTTP and HTTPS servers
