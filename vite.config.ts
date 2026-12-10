import type { Plugin } from "vite";
import { defineConfig } from "vitest/config";

// Shared header and footer, filled into every page at build (and dev) time.
// Pages contain "<!-- site:header -->" and "<!-- site:footer ...page specific text... -->".
const SITE_HEADER = `<header class="site-header">
        <div class="site-container site-header-inner">
            <a class="site-brand" href="/" aria-label="Tools – start page">
                <span class="site-mark" aria-hidden="true"><svg viewBox="0 0 20 20"><rect x="2" y="2" width="7" height="7" rx="1.6" fill="currentColor"/><rect x="11" y="2" width="7" height="7" rx="1.6" fill="#fff"/><rect x="2" y="11" width="7" height="7" rx="1.6" fill="#fff"/><rect x="11" y="11" width="7" height="7" rx="1.6" fill="#fff" fill-opacity=".55"/></svg></span>
                <span class="site-brand-name">Tools</span>
            </a>
            <nav class="site-nav" aria-label="Tools">
                <a href="/mail-header/"><span class="site-nav-long">Mail Header Analyzer</span><span class="site-nav-short">Mail headers</span></a>
                <a href="/subnet/"><span class="site-nav-long">Subnet Calculator</span><span class="site-nav-short">Subnets</span></a>
            </nav>
            <button class="site-icon-btn" id="theme-toggle" type="button" aria-label="Toggle theme"></button>
        </div>
    </header>`;

const sitePartials: Plugin = {
    name: "site-partials",
    transformIndexHtml(html) {
        return html
            .replace("<!-- site:header -->", SITE_HEADER)
            .replace(/<!-- site:footer([\s\S]*?)-->/, (_m, text: string) => `<footer class="site-container site-footer">${text.trim()}</footer>`);
    },
};

// Strict Content-Security-Policy, only for the production build
// (the dev server injects inline styles for hot reload).
const csp: Plugin = {
    name: "csp",
    apply: "build",
    transformIndexHtml(html) {
        const policy = [
            "default-src 'none'",
            "script-src 'self'",
            "style-src 'self'",
            "img-src 'self' data:",
            "base-uri 'none'",
            "form-action 'none'",
        ].join("; ");
        return html.replace(/<meta charset="UTF-8">/i, (m) => `${m}\n    <meta http-equiv="Content-Security-Policy" content="${policy}">`);
    },
};

export default defineConfig({
    base: "/",
    plugins: [sitePartials, csp],
    build: {
        target: "es2022",
        sourcemap: false,
        rollupOptions: {
            input: {
                home: "index.html",
                "mail-header": "mail-header/index.html",
                subnet: "subnet/index.html",
            },
        },
    },
    test: { environment: "node" },
});
