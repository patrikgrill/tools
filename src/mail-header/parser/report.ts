// Plain-text and Markdown exports of an analysis.
import type { Analysis, Severity, Verdict } from "./analyze";
import { formatDate, formatDuration } from "./format";

export const VERDICT_TEXT: Record<Verdict, string> = {
    ok: "Looks fine",
    suspicious: "Suspicious",
    critical: "Critical",
    unknown: "No rating possible",
};

const SEV_TEXT: Record<Severity, string> = { pass: "OK", info: "Info", warn: "Warning", fail: "Error" };

function authLine(a: Analysis): string[] {
    const r: string[] = [];
    if (a.auth.spf) r.push(`SPF=${a.auth.spf.result}`);
    for (const d of a.auth.dkim) r.push(`DKIM=${d.result}${d.props["header.d"] ? ` (${d.props["header.d"]})` : ""}`);
    if (a.auth.dmarc) r.push(`DMARC=${a.auth.dmarc.result}`);
    if (a.auth.arc) r.push(`ARC=${a.auth.arc.result}`);
    if (a.auth.compauth) r.push(`CompAuth=${a.auth.compauth.result}`);
    return r;
}

export function toText(a: Analysis): string {
    const out: string[] = [];
    out.push(`Email header analysis – ${VERDICT_TEXT[a.verdict]}`, "");
    if (a.summary.length) {
        out.push("SUMMARY");
        for (const s of a.summary) out.push(`${s.label}: ${s.value}`);
        if (!isNaN(a.totalMs)) out.push(`Delivery time: ${formatDuration(a.totalMs)}`);
        out.push("");
    }
    const auth = authLine(a);
    if (auth.length) out.push("AUTHENTICATION", auth.join(", "), "");
    if (a.findings.length) {
        out.push("FINDINGS");
        for (const f of a.findings) out.push(`[${SEV_TEXT[f.severity]}] ${f.title}${f.detail ? " – " + f.detail : ""}`);
        out.push("");
    }
    if (a.hops.length) {
        out.push("DELIVERY PATH");
        for (const h of a.hops) {
            out.push(`${h.hop}. ${h.from || "?"} → ${h.by || "?"}`);
            out.push(`   ${formatDate(h.time)}${isNaN(h.delay) ? "" : `, +${formatDuration(h.delay)}`}${h.with ? `, ${h.with}` : ""}`);
        }
        out.push("");
    }
    for (const r of [a.forefront, a.microsoft]) {
        if (!r) continue;
        out.push(r.header.toUpperCase());
        for (const f of r.fields) out.push(`${f.label}: ${f.value}${f.meaning ? ` (${f.meaning})` : ""}`);
        out.push("");
    }
    return out.join("\n").trimEnd() + "\n";
}

const md = (s: string) => s.replace(/\|/g, "\\|").replace(/\r?\n/g, " ");

export function toMarkdown(a: Analysis): string {
    const out: string[] = [];
    out.push(`# Email header analysis`, "", `**Rating:** ${VERDICT_TEXT[a.verdict]}`, "");
    if (a.summary.length) {
        out.push("## Summary", "", "| Field | Value |", "|---|---|");
        for (const s of a.summary) out.push(`| ${md(s.label)} | ${md(s.value)} |`);
        if (!isNaN(a.totalMs)) out.push(`| Delivery time | ${formatDuration(a.totalMs)} |`);
        out.push("");
    }
    const auth = authLine(a);
    if (auth.length) out.push("## Authentication", "", auth.map((x) => `- ${x}`).join("\n"), "");
    if (a.findings.length) {
        out.push("## Findings", "");
        for (const f of a.findings) out.push(`- **${SEV_TEXT[f.severity]}:** ${md(f.title)}${f.detail ? ` – ${md(f.detail)}` : ""}`);
        out.push("");
    }
    if (a.hops.length) {
        out.push("## Delivery path", "", "| # | From | By | Time | Delay | Protocol |", "|---|---|---|---|---|---|");
        for (const h of a.hops)
            out.push(`| ${h.hop} | ${md(h.from)} | ${md(h.by)} | ${formatDate(h.time)} | ${formatDuration(h.delay)} | ${md(h.with)} |`);
        out.push("");
    }
    for (const r of [a.forefront, a.microsoft]) {
        if (!r) continue;
        out.push(`## ${r.header}`, "", "| Field | Value | Meaning |", "|---|---|---|");
        for (const f of r.fields) out.push(`| ${md(f.label)} | ${md(f.value)} | ${md(f.meaning ?? "")} |`);
        out.push("");
    }
    return out.join("\n");
}

export function toJson(a: Analysis): string {
    return JSON.stringify(
        a,
        (_k, v) => (typeof v === "number" && isNaN(v) ? null : v),
        2,
    );
}
