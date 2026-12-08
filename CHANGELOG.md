# Changelog

## 0.1.0

First release.

- MCP server on stdio with five read-only tools: `dns_lookup`, `dualstack_check`, `tls_inspect`, `http_headers_audit`, `port_check`
- Public-targets-only by default: private, loopback, link-local and cloud-metadata addresses are refused, checked at connection time (including every redirect hop) so DNS rebinding can't slip through
- Text output for the model plus structured JSON in `structuredContent`
- Unit and end-to-end tests against local TCP, HTTP and HTTPS servers
