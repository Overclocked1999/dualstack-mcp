# Examples

One realistic prompt per tool, with a trimmed copy of the output. The output blocks are what the CLI prints for the same check (the MCP tools return the same findings as Markdown tables). Results were captured on 2026-12-09 and will differ as the sites change.

- [site_audit](#site_audit)
- [dualstack_check](#dualstack_check)
- [tls_inspect](#tls_inspect)
- [http_headers_audit](#http_headers_audit)
- [email_security](#email_security)
- [dns_lookup](#dns_lookup)
- [port_check](#port_check)

## site_audit

> **Prompt:** Check my site example.com and tell me what to fix first.

CLI equivalent: `dualstack-mcp audit example.com`

```
Site audit: example.com

Overall grade B (79/100)

┌──────────────────┬───────┬────────────┬─────────────────────────────┐
│ Area             │ Score │            │ Result                      │
├──────────────────┼───────┼────────────┼─────────────────────────────┤
│ IPv4/IPv6        │ 100   │ ██████████ │ dual-stack                  │
│ TLS              │ 100   │ ██████████ │ TLSv1.3, valid 76 more days │
│ Security headers │ 35    │ ████░░░░░░ │ grade E                     │
│ Email            │ 97    │ ██████████ │ grade A+                    │
│ CAA              │ 80    │ ████████░░ │ none (any CA may issue)     │
└──────────────────┴───────┴────────────┴─────────────────────────────┘

Top fixes

  1. HTTPS redirect: Plain HTTP does not redirect to HTTPS.
  2. Content-Security-Policy: Missing. A CSP is the main defence against XSS.
  ...
```

## dualstack_check

> **Prompt:** Is example.com reachable over both IPv4 and IPv6?

CLI equivalent: `dualstack-mcp check example.com`

```
example.com:443

✅ Dual-stack: reachable over IPv4 and IPv6

┌────────┬────────────────────────────────────────┬──────────────┬───────┐
│ Family │ Address                                │ Result       │ Time  │
├────────┼────────────────────────────────────────┼──────────────┼───────┤
│ IPv4   │ 172.66.147.243                         │ ✅ connected │ 18 ms │
│ IPv4   │ 104.20.23.154                          │ ✅ connected │ 23 ms │
│ IPv6   │ 2606:4700:90c5:72db:f276:42c:ef6b:ff98 │ ✅ connected │ 66 ms │
└────────┴────────────────────────────────────────┴──────────────┴───────┘
```

## tls_inspect

> **Prompt:** When does the TLS certificate for example.com expire, and is the chain valid?

CLI equivalent: `dualstack-mcp tls example.com`

```
TLS for example.com:443

✅ Certificate valid and trusted

┌─────────────┬───────────────────────────────────┐
│ Subject     │ example.com                       │
│ Issuer      │ Cloudflare TLS Issuing ECC CA 3   │
│ Valid until │ 2027-02-22 (76 days)              │
│ Covers      │ example.com, *.example.com        │
│ Key         │ EC P-256 256-bit                  │
│ Protocol    │ TLSv1.3 · TLS_AES_256_GCM_SHA384  │
│ ALPN        │ h2                                │
└─────────────┴───────────────────────────────────┘
```

## http_headers_audit

> **Prompt:** Grade the security headers on https://example.com.

CLI equivalent: `dualstack-mcp headers https://example.com`

```
Security headers for https://example.com/

Grade E (30/100) · HTTP 200

┌────┬───────────────────────────┬─────────────────────────────────────────────────────────────┐
│    │ Header                    │ Finding                                                     │
├────┼───────────────────────────┼─────────────────────────────────────────────────────────────┤
│ ❌ │ Strict-Transport-Security │ Missing. Browsers may be downgraded to HTTP on first visit. │
│    │                           │ Add max-age=31536000; includeSubDomains.                    │
│ ❌ │ Content-Security-Policy   │ Missing. A CSP is the main defence against XSS.             │
│ ❌ │ X-Content-Type-Options    │ Missing. Set to nosniff.                                    │
│ ✅ │ HTTP/3                    │ Advertised via Alt-Svc.                                     │
  ...
```

## email_security

> **Prompt:** Is the email setup for github.com safe against spoofing?

CLI equivalent: `dualstack-mcp email github.com`

```
Email security for github.com

Grade A+ (100/100)

┌────┬─────────┬──────────────────────────────────────────────────────────┐
│    │ Check   │ Finding                                                  │
├────┼─────────┼──────────────────────────────────────────────────────────┤
│ ✅ │ MX      │ 1 mail server: github-com.mail.protection.outlook.com.   │
│ ✅ │ SPF     │ Present, ends in ~all, 8 DNS lookups.                    │
│ ✅ │ DMARC   │ Policy quarantine.                                       │
│ ✅ │ DKIM    │ Key found for selectors google, k1, s1, selector1.       │
│ ℹ️ │ MTA-STS │ Not published (optional; forces TLS for incoming mail).  │
│ ℹ️ │ TLS-RPT │ Not published (optional; reports TLS delivery failures). │
└────┴─────────┴──────────────────────────────────────────────────────────┘
```

## dns_lookup

> **Prompt:** Show the A, MX and NS records for example.com.

CLI equivalent: `dualstack-mcp dns example.com --type A,MX,NS`

```
DNS records for example.com
Resolver: system

┌──────┬───────────────────────────┬─────┐
│ Type │ Value                     │ TTL │
├──────┼───────────────────────────┼─────┤
│ A    │ 104.20.23.154             │ 167 │
│ A    │ 172.66.147.243            │ 167 │
│ NS   │ elliott.ns.cloudflare.com │     │
│ NS   │ hera.ns.cloudflare.com    │     │
└──────┴───────────────────────────┴─────┘
```

Add `resolver` (for example `cloudflare` or `9.9.9.9`) to ask a specific resolver, e.g. to compare answers after a DNS change.

## port_check

> **Prompt:** Which of ports 22, 80 and 443 are open on example.com?

CLI equivalent: `dualstack-mcp ports example.com --ports 22,80,443`

```
Ports on example.com (172.66.147.243)

┌──────┬─────────┬─────────────────────────┬─────────┐
│ Port │ Service │ State                   │ Time    │
├──────┼─────────┼─────────────────────────┼─────────┤
│ 22   │ SSH     │ 🟡 filtered (no answer) │ 3002 ms │
│ 80   │ HTTP    │ 🟢 open                 │ 48 ms   │
│ 443  │ HTTPS   │ 🟢 open                 │ 46 ms   │
└──────┴─────────┴─────────────────────────┴─────────┘
```
