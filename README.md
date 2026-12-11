# Tools

Source of **tools.patriks.cloud**: a small collection of network and email helpers.
Everything is a static site. All processing happens in the browser: no cookies, no telemetry,
no external resources. The only server-side part is two tiny nginx endpoints for “What's my IP”,
and that page is the only one that contacts another server (Cloudflare, see below).

| Path | Tool |
|---|---|
| `/` | Start page |
| `/mail-header/` | **Mail Header Analyzer**: delivery path, SPF/DKIM/DMARC/ARC, Microsoft 365 spam filter verdicts, overall rating |
| `/subnet/` | **IP Subnet Calculator**: IPv4/IPv6 calculator, subnet split with CSV export, VLSM planner |
| `/myip/` | **What's my IP**: public IPv4 and IPv6 address, browser details |
| `/ip`, `/ip.json` | Caller's IP as plain text or JSON, for scripts (`curl tools.patriks.cloud/ip`) |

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

## What's my IP

- `/ip` returns the caller's address as plain text, `/ip.json` as `{"ip":"203.0.113.9","version":4}`.
  Both are answered by nginx directly (`docker/nginx.conf`), with `Cache-Control: no-store` and CORS `*`.
- The page shows the address used for the page itself (`/ip.json`), then checks each address family
  separately with Cloudflare's trace endpoint: `https://1.1.1.1/cdn-cgi/trace` (IPv4 only) and
  `https://[2606:4700:4700::1111]/cdn-cgi/trace` (IPv6 only). Behind Cloudflare a hostname always has
  both A and AAAA records, so only an IP literal can force the address family. If `/ip.json` is not
  available (plain static hosting), the page shows Cloudflare's result instead.
- Browser details (user agent, languages, time zone, screen, DNT/GPC) are read locally with JavaScript.
- The address is classified (public, private, CGNAT, …) with the subnet calculator's core and can be
  opened there with one click.
- `npm run dev` answers `/ip` and `/ip.json` itself, so the page also works locally.

### Cloudflare Tunnel

The site is published through Cloudflare Tunnel; no extra DNS records are needed.

- **Client IP:** cloudflared sends the visitor's address in `CF-Connecting-IP`. nginx uses that
  header only for requests from loopback or private addresses, where cloudflared connects from
  (`docker/real-ip.conf`). If cloudflared reaches nginx from another address, mount your own
  `real-ip.conf` (see `docker-compose.yml`).
- **Port:** `docker-compose.yml` publishes port 8080 on `127.0.0.1` only, for cloudflared running on
  the host. If cloudflared runs as a container in the same Docker network, remove the `ports` section
  and point the tunnel at `http://tools:8080`. Do not publish the port to other networks, otherwise
  clients could send their own `CF-Connecting-IP`.
- **CSP:** `/myip/` gets `connect-src 'self' https:` (`docker/security-headers-myip.conf` and the meta tag
  built in `vite.config.ts`), because CSP cannot list IPv6 literals. All other pages keep the strict
  policy without `connect-src`.

## Development

Requires Node.js 20.19 or newer.

```powershell
npm install
npm run dev        # dev server on http://localhost:5173
npm test           # unit tests for all tools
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
src/myip/                  What's my IP: ip.ts (parsing), main.ts (UI)
myip/index.html            What's my IP page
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
- answers `/ip` and `/ip.json` and takes the real client IP from `CF-Connecting-IP` (`docker/real-ip.conf`)
- offers a health check at `/healthz`

Cloudflare Tunnel (or any other reverse proxy) handles TLS and forwards to port 8080 of the container.
Redirects are relative, so the proxy does not need to rewrite them. With a proxy other than Cloudflare,
change `real_ip_header` in `docker/real-ip.conf` to `X-Forwarded-For` and add `real_ip_recursive on;`.

The build uses absolute paths (`base: "/"`), so the site must be served at the root of its domain.
