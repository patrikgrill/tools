import { buildReport, type AntispamReport } from "./antispam";
import { summarizeAuth, type AuthResult, type AuthSummary } from "./auth";
import { parseDate } from "./dates";
import { findAll, findFirst, splitHeaders, type Header } from "./headers";
import { buildHops, isPrivateIp, type Hop } from "./received";
import type { Severity } from "./types";

export type { Severity, Header, Hop, AuthResult, AuthSummary, AntispamReport };

export interface SummaryField {
    key: string;
    label: string;
    value: string;
}

export interface Finding {
    severity: Severity;
    title: string;
    detail?: string;
}

export type Verdict = "ok" | "suspicious" | "critical" | "unknown";

export interface Analysis {
    headers: Header[];
    summary: SummaryField[];
    sentAt: number;
    hops: Hop[];
    totalMs: number;
    auth: AuthSummary;
    forefront?: AntispamReport;
    microsoft?: AntispamReport;
    findings: Finding[];
    verdict: Verdict;
    domains: { from?: string; returnPath?: string; replyTo?: string; dkim: string[] };
}

const SUMMARY_FIELDS: [string, string][] = [
    ["Subject", "Subject"],
    ["From", "From"],
    ["Sender", "Sender"],
    ["Reply-To", "Reply-To"],
    ["Return-Path", "Return-Path"],
    ["To", "To"],
    ["CC", "Cc"],
    ["Date", "Sent"],
    ["Message-ID", "Message-ID"],
    ["Archived-At", "Archived at"],
];

export function domainOf(address: string | undefined): string | undefined {
    if (!address) return undefined;
    // Prefer the last address in angle brackets: "Name <user@domain>". The display name itself
    // may contain "<...>" or even a fake address, so the last bracketed address wins.
    const bracketed = [...address.matchAll(/<([^<>]*@[^<>]*)>/g)].map((m) => m[1] ?? "");
    const addr = bracketed.length ? (bracketed[bracketed.length - 1] ?? "") : address;
    const all = [...addr.matchAll(/@([a-z0-9.-]+\.[a-z]{2,})/gi)];
    return all[all.length - 1]?.[1]?.toLowerCase().replace(/\.$/, "");
}

/** Very small "organizational domain" approximation: last two labels (three for e.g. co.uk / gv.at). */
export function orgDomain(domain: string | undefined): string | undefined {
    if (!domain) return undefined;
    const labels = domain.toLowerCase().split(".");
    const secondLevel = /^(co|com|net|org|gv|ac|or|gov|edu)$/;
    const n = labels.length >= 3 && secondLevel.test(labels[labels.length - 2] ?? "") ? 3 : 2;
    return labels.slice(-n).join(".");
}

const RESULT_SEVERITY: Record<string, Record<string, Severity>> = {
    spf: { pass: "pass", fail: "fail", softfail: "warn", neutral: "warn", none: "warn", temperror: "warn", permerror: "warn" },
    dkim: { pass: "pass", fail: "fail", neutral: "warn", none: "warn", policy: "warn", temperror: "warn", permerror: "warn" },
    dmarc: { pass: "pass", bestguesspass: "warn", fail: "fail", none: "warn", temperror: "warn", permerror: "warn" },
    arc: { pass: "pass", fail: "warn", none: "info" },
    compauth: { pass: "pass", softpass: "pass", fail: "fail", none: "warn" },
};

export function resultSeverity(method: string, result: string | undefined): Severity {
    if (!result) return "info";
    return RESULT_SEVERITY[method]?.[result] ?? "info";
}

function authFindings(auth: AuthSummary): Finding[] {
    const f: Finding[] = [];
    const label: Record<string, string> = { spf: "SPF", dkim: "DKIM", dmarc: "DMARC", compauth: "Composite Auth (Microsoft)" };

    const add = (method: string, r: AuthResult | undefined, passText: string, failText: string) => {
        if (!r) return;
        const sev = resultSeverity(method, r.result);
        const name = label[method] ?? method.toUpperCase();
        f.push({
            severity: sev,
            title: `${name}: ${r.result}`,
            detail: sev === "pass" ? passText : failText + (r.comment ? ` (${r.comment})` : ""),
        });
    };

    add("spf", auth.spf, "The sending server is authorized for the sender domain.", "According to SPF, the sending server is not (clearly) authorized.");
    if (auth.dkim.length) {
        const best = auth.dkim.find((d) => d.result === "pass") ?? auth.dkim[0];
        const domains = auth.dkim.filter((d) => d.result === "pass").map((d) => d.props["header.d"] ?? d.props["header.i"]).filter(Boolean);
        add("dkim", best, `Valid signature${domains.length ? " from " + domains.join(", ") : ""}.`, "No valid DKIM signature.");
    }
    add("dmarc", auth.dmarc, "The visible sender domain is confirmed by SPF or DKIM.", "The visible sender domain is not authenticated.");
    add("compauth", auth.compauth, "Microsoft 365 considers the sender authenticated.", "Microsoft 365 could not authenticate the sender.");

    if (!auth.spf && !auth.dkim.length && !auth.dmarc && !auth.compauth) {
        f.push({ severity: "info", title: "No authentication results", detail: "No Authentication-Results or Received-SPF header was found." });
    }
    return f;
}

function antispamFindings(report: AntispamReport | undefined): Finding[] {
    if (!report) return [];
    const out: Finding[] = [];
    for (const field of report.fields) {
        if (!field.severity || field.severity === "pass" || field.severity === "info") continue;
        out.push({ severity: field.severity, title: `${field.label}: ${field.value}`, detail: field.meaning });
    }
    return out;
}

export function analyze(raw: string): Analysis {
    const headers = splitHeaders(raw);
    const val = (n: string) => findFirst(headers, n);

    const summary: SummaryField[] = [];
    for (const [key, label] of SUMMARY_FIELDS) {
        const v = val(key);
        if (v) summary.push({ key, label, value: v });
    }

    const { hops, totalMs } = buildHops(findAll(headers, "Received"));
    const auth = summarizeAuth(headers);

    const ff = val("X-Forefront-Antispam-Report");
    const ms = val("X-Microsoft-Antispam");
    const forefront = ff ? buildReport("X-Forefront-Antispam-Report", ff) : undefined;
    const microsoft = ms ? buildReport("X-Microsoft-Antispam", ms) : undefined;

    const domains = {
        from: domainOf(val("From")),
        returnPath: domainOf(val("Return-Path")),
        replyTo: domainOf(val("Reply-To")),
        dkim: auth.dkimSignatures.map((s) => s.domain.toLowerCase()).filter(Boolean),
    };

    const findings: Finding[] = [...authFindings(auth), ...antispamFindings(forefront), ...antispamFindings(microsoft)];

    // Domain consistency checks
    if (domains.from && domains.replyTo && orgDomain(domains.from) !== orgDomain(domains.replyTo)) {
        findings.push({
            severity: "warn",
            title: "Reply address differs",
            detail: `Replies go to ${domains.replyTo}, the sender is ${domains.from}. Typical for phishing, but also for newsletter services.`,
        });
    }
    if (domains.from && domains.returnPath && orgDomain(domains.from) !== orgDomain(domains.returnPath)) {
        findings.push({
            severity: "info",
            title: "Envelope sender differs",
            detail: `Return-Path ${domains.returnPath} ≠ From ${domains.from}. Common for mailing services; DMARC checks whether this is allowed.`,
        });
    }

    // Transport checks
    const plain = hops.filter((h) => h.encryption === "plain" && h.ips.some((ip) => !isPrivateIp(ip)));
    if (plain.length) {
        findings.push({
            severity: "info",
            title: `${plain.length} hop${plain.length > 1 ? "s" : ""} without detectable TLS encryption`,
            detail: plain.map((h) => `Hop ${h.hop}: ${h.by.split(" ")[0] || "?"}`).join(", "),
        });
    }
    const negative = hops.filter((h) => h.delay < -1000);
    if (negative.length) {
        findings.push({ severity: "info", title: "Negative delay", detail: "At least one server has a clock that is off." });
    }
    if (totalMs > 60 * 60 * 1000) {
        findings.push({ severity: "warn", title: "Long delivery time", detail: "Delivery took longer than one hour." });
    }
    if (!hops.length && headers.length) {
        findings.push({ severity: "info", title: "No Received headers", detail: "The delivery path cannot be traced (e.g. a sent message)." });
    }

    const hasSignal = findings.some((f) => f.severity !== "info") || !!forefront || !!auth.spf || !!auth.dmarc;
    const verdict: Verdict = findings.some((f) => f.severity === "fail")
        ? "critical"
        : findings.some((f) => f.severity === "warn")
          ? "suspicious"
          : hasSignal
            ? "ok"
            : "unknown";

    const order: Record<Severity, number> = { fail: 0, warn: 1, info: 2, pass: 3 };
    findings.sort((a, b) => order[a.severity] - order[b.severity]);

    const date = val("Date");
    return {
        headers,
        summary,
        sentAt: date ? parseDate(date) : NaN,
        hops,
        totalMs,
        auth,
        forefront,
        microsoft,
        findings,
        verdict,
        domains,
    };
}
