# Tools

Source of **tools.patriks.cloud**: a small collection of network and email helpers.
Everything is a static site. All processing happens in the browser: no backend, no cookies,
no telemetry, no external resources.

| Path | Tool |
|---|---|
| `/` | Start page |
| `/mail-header/` | **Mail Header Analyzer**: delivery path, SPF/DKIM/DMARC/ARC, Microsoft 365 spam filter verdicts, overall rating |
| `/subnet/` | **IP Subnet Calculator**: IPv4/IPv6 calculator, subnet split with CSV export, VLSM planner |

## Mail Header Analyzer

Based on Microsoft's [Message Header Analyzer](https://github.com/microsoft/MHA) (MIT, see `LICENSE-MHA`).
The parsers for headers, Received lines, dates, RFC 2047 and the anti-spam reports were ported;
jQuery, dayjs, codepage and Application Insights were dropped.

- **Overall rating:** looks fine / suspicious / critical, with a sorted list of findings
- **Authentication:** SPF, DKIM, DMARC, ARC and CompAuth from `Authentication-Results` and `Received-SPF`, DKIM selectors
- **Timeline:** delivery path with delay bars, TLS detection, public and private IPs
- **Anti-spam explained:** SCL, BCL, PCL, SFV, CAT, IPV, SFTY in plain language
- **Domain checks:** different Reply-To or Return-Path domains are reported
- **Export:** copy report, Markdown, JSON, print/PDF; `.eml` drag & drop; header filter
- **Security:** no `innerHTML`; the `Archived-At` link injection of the original is fixed

## IP Subnet Calculator

- Input such as `192.168.1.10/24`, `10.0.0.1 255.255.0.0`, wildcard masks, `2001:db8::1/48`, IPv4-mapped IPv6
- Subnet mask drop-down, network/broadcast/host range, host count (incl. /31 per RFC 3021),
  address type (private, CGNAT, ULA, documentation, …), hex value, PTR name
- Binary view with network and host bits
- Split into subnets with table and CSV export (`;`-separated)
- VLSM planner (IPv4): `name hosts` per line, largest first, free space listed as CIDR blocks
- Click any value to copy it; the input is kept in the URL (`#q=10.0.0.0%2F8`) for sharing

## Development

Requires Node.js 20.19 or newer.

```powershell
npm install
npm run dev        # dev server on http://localhost:5173
npm test           # unit tests for both tools
npm run build      # production build to dist/
```

Layout:

```
index.html                 start page
mail-header/index.html     Mail Header Analyzer page
subnet/index.html          IP Subnet Calculator page
src/shared/                site header/footer styles, theme toggle
src/home/                  start page styles
src/mail-header/           analyzer: parser/ (logic), ui/ (rendering), main.ts
src/subnet/                calculator: subnet.js (logic), app.js (UI)
tests/                     Vitest tests
vite.config.ts             multi-page build, shared header/footer, CSP meta tag
```

The site header and footer are defined once in `vite.config.ts` and filled into every page
(`<!-- site:header -->`, `<!-- site:footer … -->`). To add a tool, create `<tool>/index.html`,
add it to `build.rollupOptions.input` and to the navigation in `SITE_HEADER`, and add a card on the start page.

## Docker

```powershell
docker compose up -d --build
```

The site is then served on port 8080. The image:

- builds in a Node stage and only succeeds if all tests pass
- serves `dist/` with `nginxinc/nginx-unprivileged` (no root, port 8080)
- runs read-only, without Linux capabilities and with `no-new-privileges` (see `docker-compose.yml`)
- sends a strict Content-Security-Policy and other security headers (`docker/security-headers.conf`)
- caches fingerprinted assets for a year and revalidates the pages
- offers a health check at `/healthz`

Behind a reverse proxy (Traefik, Caddy, nginx) forward `tools.patriks.cloud` to port 8080 of the
container; the proxy handles TLS. Redirects are relative, so the proxy does not need to rewrite them.

The build uses absolute paths (`base: "/"`), so the site must be served at the root of its domain.
