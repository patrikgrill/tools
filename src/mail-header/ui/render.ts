import type { Analysis, AntispamReport, AuthResult, Finding, Hop, Severity } from "../parser/analyze";
import { resultSeverity } from "../parser/analyze";
import { docUrl, formatDate, formatDuration, formatUtc, safeHttpUrl } from "../parser/format";
import { isPrivateIp } from "../parser/received";
import { VERDICT_TEXT } from "../parser/report";
import { h, icon } from "./dom";
import { ICONS } from "./icons";

const SEV_ICON: Record<Severity, string[]> = { pass: ICONS.check, info: ICONS.info, warn: ICONS.alert, fail: ICONS.x };
const SEV_LABEL: Record<Severity, string> = { pass: "OK", info: "Info", warn: "Warning", fail: "Error" };

function card(title: string, iconPaths: string[] | null, ...body: (Node | null | false)[]): HTMLElement {
    return h(
        "section",
        { class: "card" },
        h("h2", { class: "card-title" }, iconPaths ? icon(iconPaths) : null, title),
        ...body,
    );
}

function headerLink(name: string, text = name): Node {
    const url = docUrl(name);
    return url ? h("a", { href: url, target: "_blank", rel: "noopener noreferrer", title: "Open specification" }, text) : document.createTextNode(text);
}

// ---------- Verdict ----------

const VERDICT_DESC: Record<Analysis["verdict"], string> = {
    ok: "Authentication and spam filter show nothing unusual.",
    suspicious: "Some checks did not pass or look unusual. Please review the findings.",
    critical: "At least one check failed. Be careful with links, attachments and payment requests.",
    unknown: "The headers contain no authentication or spam filter results.",
};

function findingItem(f: Finding): HTMLElement {
    return h(
        "li",
        { class: `finding sev-${f.severity}` },
        h("span", { class: "finding-icon", title: SEV_LABEL[f.severity] }, icon(SEV_ICON[f.severity])),
        h("div", null, h("div", { class: "finding-title" }, f.title), f.detail ? h("div", { class: "finding-detail" }, f.detail) : null),
    );
}

export function renderVerdict(a: Analysis): HTMLElement {
    const iconFor = { ok: ICONS.check, suspicious: ICONS.alert, critical: ICONS.x, unknown: ICONS.info }[a.verdict];
    const counts = (["fail", "warn"] as Severity[])
        .map((s) => ({ s, n: a.findings.filter((f) => f.severity === s).length }))
        .filter((c) => c.n);
    return h(
        "section",
        { class: `card verdict verdict-${a.verdict}` },
        h(
            "div",
            { class: "verdict-head" },
            h("div", { class: "verdict-badge" }, icon(iconFor, "icon icon-lg")),
            h(
                "div",
                null,
                h("div", { class: "verdict-kicker" }, "Overall rating"),
                h("div", { class: "verdict-title" }, VERDICT_TEXT[a.verdict]),
                h("p", { class: "verdict-desc" }, VERDICT_DESC[a.verdict]),
                counts.length
                    ? h("div", { class: "verdict-counts" }, counts.map((c) => h("span", { class: `pill sev-${c.s}` }, `${c.n} × ${SEV_LABEL[c.s]}`)))
                    : null,
            ),
        ),
        a.findings.length ? h("ul", { class: "findings" }, a.findings.map(findingItem)) : null,
    );
}

// ---------- Authentication ----------

function authTile(name: string, method: string, results: AuthResult[], hint: string): HTMLElement {
    const r = results[0];
    const sev: Severity = r ? resultSeverity(method, results.find((x) => x.result === "pass")?.result ?? r.result) : "info";
    const value = r ? [...new Set(results.map((x) => x.result))].join(" / ") : "not present";
    const details: string[] = [];
    for (const x of results) {
        const p = x.props;
        const d = p["header.d"] ?? p["header.from"] ?? p["smtp.mailfrom"] ?? p["header.i"] ?? p["envelope-from"];
        if (d) details.push(d);
        if (p["reason"]) details.push(`reason ${p["reason"]}`);
        if (p["action"]) details.push(`action ${p["action"]}`);
    }
    return h(
        "div",
        { class: `auth-tile sev-${sev}`, title: r ? [r.comment, `Source: ${r.source}`].filter(Boolean).join("\n") : hint },
        h("div", { class: "auth-name" }, name),
        h("div", { class: "auth-value" }, icon(SEV_ICON[sev], "icon icon-sm"), value),
        h("div", { class: "auth-detail" }, [...new Set(details)].join(" · ") || hint),
    );
}

export function renderAuth(a: Analysis): HTMLElement {
    const sigs = a.auth.dkimSignatures;
    return card(
        "Authentication",
        ICONS.shield,
        h(
            "div",
            { class: "auth-grid" },
            authTile("SPF", "spf", a.auth.spf ? [a.auth.spf] : [], "Sending server authorization"),
            authTile("DKIM", "dkim", a.auth.dkim, "Cryptographic signature"),
            authTile("DMARC", "dmarc", a.auth.dmarc ? [a.auth.dmarc] : [], "Sender domain alignment"),
            authTile("ARC", "arc", a.auth.arc ? [a.auth.arc] : [], "Forwarding chain"),
            a.auth.compauth ? authTile("CompAuth", "compauth", [a.auth.compauth], "Microsoft 365") : null,
        ),
        sigs.length
            ? h(
                  "p",
                  { class: "muted small" },
                  `DKIM signatures: `,
                  sigs.map((s, i) => [i ? ", " : "", h("code", null, `${s.selector || "?"}._domainkey.${s.domain || "?"}`), s.algorithm ? ` (${s.algorithm})` : ""]),
              )
            : null,
    );
}

// ---------- Summary ----------

export function renderSummary(a: Analysis): HTMLElement | null {
    if (!a.summary.length) return null;
    const rows = a.summary.map((s) => {
        let value: Node | string = s.value;
        if (s.key === "Date") {
            value = h("span", { title: formatUtc(a.sentAt) }, isNaN(a.sentAt) ? s.value : formatDate(a.sentAt));
        } else if (s.key === "Archived-At") {
            const url = safeHttpUrl(s.value);
            value = url ? h("a", { href: url, target: "_blank", rel: "noopener noreferrer" }, s.value) : s.value;
        }
        return h("tr", null, h("th", null, headerLink(s.key, s.label)), h("td", { class: "wrap" }, value));
    });
    if (!isNaN(a.totalMs)) {
        rows.push(h("tr", null, h("th", null, "Delivery time"), h("td", null, formatDuration(a.totalMs))));
    }
    return card("Summary", ICONS.envelope, h("table", { class: "kv" }, h("tbody", null, rows)));
}

// ---------- Timeline ----------

const ENC: Record<Hop["encryption"], { label: string; cls: string; icon: string[]; title: string }> = {
    tls: { label: "TLS", cls: "enc-tls", icon: ICONS.lock, title: "Encrypted transport detected" },
    plain: { label: "unencrypted", cls: "enc-plain", icon: ICONS.unlock, title: "No sign of TLS" },
    internal: { label: "internal", cls: "enc-internal", icon: ICONS.server, title: "Internal transport (e.g. HTTP/MAPI)" },
    unknown: { label: "", cls: "", icon: [], title: "" },
};

function hostName(s: string): string {
    return (s.split(/[\s(]/)[0] ?? "").trim() || "unknown";
}

function hopItem(hop: Hop, maxDelay: number): HTMLElement {
    const enc = ENC[hop.encryption];
    const delayCls = isNaN(hop.delay) ? "" : hop.delay < -1000 ? "delay-neg" : hop.delay > 10 * 60_000 ? "delay-slow" : "";
    const bar = h("div", { class: "delay-bar" }, h("span", { class: "delay-fill" }));
    const fill = bar.firstElementChild as HTMLElement;
    const width = hop.delay > 0 && maxDelay > 0 ? Math.max(2, (hop.delay / maxDelay) * 100) : 0;
    fill.style.width = `${width}%`;

    const meta: (Node | string)[] = [];
    if (hop.with) meta.push(h("span", { class: "chip" }, hop.with));
    if (enc.label) meta.push(h("span", { class: `chip ${enc.cls}`, title: enc.title }, icon(enc.icon, "icon icon-xs"), enc.label));
    for (const ip of hop.ips) meta.push(h("span", { class: `chip mono ${isPrivateIp(ip) ? "ip-private" : ""}`, title: isPrivateIp(ip) ? "Private/internal IP" : "Public IP" }, ip));
    if (hop.via) meta.push(h("span", { class: "chip" }, `via ${hop.via}`));

    return h(
        "li",
        { class: `hop ${delayCls}` },
        h("div", { class: "hop-dot" }, String(hop.hop)),
        h(
            "div",
            { class: "hop-body" },
            h(
                "div",
                { class: "hop-head" },
                h("div", { class: "hop-route" }, h("span", { class: "host", title: hop.from }, hostName(hop.from)), h("span", { class: "arrow" }, "→"), h("span", { class: "host", title: hop.by }, hostName(hop.by))),
                h(
                    "div",
                    { class: "hop-time" },
                    h("span", { title: formatUtc(hop.time) }, formatDate(hop.time)),
                    isNaN(hop.delay) ? null : h("span", { class: "hop-delay" }, (hop.delay >= 0 ? "+" : "") + formatDuration(hop.delay)),
                ),
            ),
            bar,
            meta.length ? h("div", { class: "hop-meta" }, meta) : null,
            h(
                "details",
                { class: "hop-details" },
                h("summary", null, "Details"),
                h(
                    "table",
                    { class: "kv small" },
                    h(
                        "tbody",
                        null,
                        (
                            [
                                ["From", hop.from],
                                ["By", hop.by],
                                ["Protocol", hop.with],
                                ["ID", hop.id],
                                ["For", hop.for],
                                ["Via", hop.via],
                                ["Time (UTC)", formatUtc(hop.time)],
                            ] as [string, string][]
                        )
                            .filter(([, v]) => v)
                            .map(([k, v]) => h("tr", null, h("th", null, k), h("td", { class: "wrap mono" }, v))),
                        h("tr", null, h("th", null, "Original"), h("td", { class: "wrap mono" }, hop.source)),
                    ),
                ),
            ),
        ),
    );
}

export function renderTimeline(a: Analysis): HTMLElement | null {
    if (!a.hops.length) return null;
    const maxDelay = Math.max(0, ...a.hops.map((x) => (isNaN(x.delay) ? 0 : x.delay)));
    const total = isNaN(a.totalMs) ? "" : `Total ${formatDuration(a.totalMs)}`;
    return card(
        "Delivery path",
        ICONS.clock,
        h("p", { class: "muted small" }, `${a.hops.length} hop${a.hops.length === 1 ? "" : "s"}, oldest first. ${total}`),
        h("ol", { class: "timeline" }, a.hops.map((hop) => hopItem(hop, maxDelay))),
    );
}

// ---------- Antispam ----------

export function renderAntispam(report: AntispamReport | undefined): HTMLElement | null {
    if (!report || !report.fields.length) return null;
    return card(
        report.header,
        ICONS.shield,
        h(
            "table",
            { class: "grid-table" },
            h("thead", null, h("tr", null, h("th", null, "Field"), h("th", null, "Value"), h("th", null, "Meaning"))),
            h(
                "tbody",
                null,
                report.fields.map((f) =>
                    h(
                        "tr",
                        { class: f.severity ? `sev-row sev-${f.severity}` : "" },
                        h("td", null, f.label, h("div", { class: "muted mono xsmall" }, f.key)),
                        h("td", { class: "mono wrap" }, f.value || "–"),
                        h("td", null, f.severity ? h("span", { class: `dot sev-${f.severity}` }) : null, f.meaning ?? ""),
                    ),
                ),
            ),
        ),
        h("p", { class: "muted xsmall" }, headerLink(report.header, "Microsoft documentation")),
    );
}

// ---------- All headers ----------

export function renderAllHeaders(a: Analysis): HTMLElement {
    const filter = h("input", { type: "search", class: "input filter", placeholder: "Filter headers …", "aria-label": "Filter headers" });
    const rows = a.headers.map((hd, i) =>
        h("tr", { "data-search": `${hd.name}\n${hd.value}`.toLowerCase() }, h("td", { class: "muted" }, String(i + 1)), h("td", { class: "nowrap" }, headerLink(hd.name)), h("td", { class: "wrap mono" }, hd.value)),
    );
    const count = h("span", { class: "muted small" }, `${rows.length} headers`);
    filter.addEventListener("input", () => {
        const q = filter.value.trim().toLowerCase();
        let n = 0;
        for (const r of rows) {
            const show = !q || (r.dataset["search"] ?? "").includes(q);
            r.hidden = !show;
            if (show) n++;
        }
        count.textContent = q ? `${n} of ${rows.length} headers` : `${rows.length} headers`;
    });
    return card(
        "All headers",
        ICONS.search,
        h("div", { class: "filter-row" }, filter, count),
        h(
            "div",
            { class: "table-scroll" },
            h("table", { class: "grid-table" }, h("thead", null, h("tr", null, h("th", null, "#"), h("th", null, "Header"), h("th", null, "Value"))), h("tbody", null, rows)),
        ),
    );
}
