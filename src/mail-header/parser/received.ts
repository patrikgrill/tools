// Received header parsing and hop delay computation.
// Ported from Microsoft MHA (Received.ts, MIT) and extended with TLS / IP detection.
import { parseDate } from "./dates";

export type Encryption = "tls" | "plain" | "internal" | "unknown";

export interface Hop {
    hop: number;
    from: string;
    by: string;
    with: string;
    id: string;
    for: string;
    via: string;
    /** Epoch ms, NaN if unknown */
    time: number;
    /** Delay to the previous hop in ms, NaN if unknown */
    delay: number;
    /** Share of the total positive delay, 0..100 */
    percent: number;
    encryption: Encryption;
    ips: string[];
    source: string;
}

const FIELDS = ["from", "by", "with", "id", "for", "via"] as const;
type Field = (typeof FIELDS)[number];

export function parseReceived(header: string): Omit<Hop, "hop" | "delay" | "percent"> {
    const fields: Record<Field, string> = { from: "", by: "", with: "", id: "", for: "", via: "" };
    let time = NaN;
    let text = header.replace(/\r\n|\r|\n/g, " ");

    // Some bad dates don't wrap UTC in parentheses.
    text = text.replace(/\(UTC\)|UTC/gi, "(UTC)");

    // The date, if present, is at the end, separated by a ";".
    let iDate = text.lastIndexOf(";");
    if (iDate === -1) {
        // SendGrid & co. omit the semicolon: look for a weekday, then for y-m-d.
        text = text.replace(/\s*(Mon|Tue|Wed|Thu|Fri|Sat|Sun)/g, "; $1");
        iDate = text.lastIndexOf(";");
    }
    if (iDate === -1) {
        text = text.replace(/\s*(\d{4}-\d{1,2}-\d{1,2})/g, "; $1");
        iDate = text.lastIndexOf(";");
    }
    if (iDate !== -1 && text.length !== iDate + 1) {
        time = parseDate(text.substring(iDate + 1));
        text = text.substring(0, iDate);
    }

    const add = (f: Field, v: string) => {
        if (!v) return;
        fields[f] = fields[f] ? `${fields[f]}; ${v}` : v;
    };

    // Malformed Postfix: "by example.com (Postfix, from userid 1001) id 1234ABCD"
    const postfix = /(.*)by (.*? \(Postfix, from userid .*?\))(.*)/im.exec(text);
    if (postfix) {
        add("by", postfix[2] ?? "");
        text = `${postfix[1] ?? ""}${postfix[3] ?? ""}`;
    }
    // Malformed qmail: "(qmail 10876 invoked from network)"
    const qmail = /(.*)\((qmail .*? invoked from .*?)\)(.*)/im.exec(text);
    if (qmail) {
        add("by", qmail[2] ?? "");
        text = `${qmail[1] ?? ""}${qmail[3] ?? ""}`;
    }

    const tokens = text.split(/\s+/);
    const matches: { field: Field; i: number }[] = [];
    tokens.forEach((tok, i) => {
        const f = tok.toLowerCase() as Field;
        if ((FIELDS as readonly string[]).includes(f)) matches.push({ field: f, i });
    });
    matches.forEach((m, k) => {
        const end = matches[k + 1]?.i ?? tokens.length;
        add(m.field, tokens.slice(m.i + 1, end).join(" ").trim());
    });

    return {
        ...fields,
        time,
        encryption: detectEncryption(fields.with, header),
        ips: extractIps(fields.from),
        source: header,
    };
}

function detectEncryption(withField: string, full: string): Encryption {
    const w = withField.toUpperCase();
    const all = full.toUpperCase();
    if (/\bMAPI\b|\bHTTPS?\b/.test(w) && !/SMTP/.test(w)) return "internal";
    if (/ESMTPS|ESMTPSA|SMTPS|UTF8SMTPS|TLS|SSL|CIPHER=|VERSION=TLS/.test(w) || /\(VERSION=TLS|CIPHER=|USING TLS/.test(all))
        return "tls";
    if (/\bE?SMTPA?\b|\bLMTPA?\b|UTF8SMTPA?\b/.test(w)) {
        // Microsoft-internal hops are reported as "Microsoft SMTP Server" without TLS details.
        if (/MICROSOFT SMTP SERVER/.test(w)) return "unknown";
        return "plain";
    }
    return "unknown";
}

const IPV4 = /(?<![\d.])(?:25[0-5]|2[0-4]\d|1?\d?\d)(?:\.(?:25[0-5]|2[0-4]\d|1?\d?\d)){3}(?![\d.])/g;
const IPV6 = /(?<![\w:])(?:[0-9a-f]{1,4}:){2,7}(?::|[0-9a-f]{1,4})(?![\w:])|(?<![\w:])(?:[0-9a-f]{1,4}:){1,6}:(?:[0-9a-f]{1,4}(?::[0-9a-f]{1,4})*)?(?![\w:])/gi;

export function extractIps(text: string): string[] {
    const found = [...(text.match(IPV4) ?? []), ...(text.match(IPV6) ?? []).map((s) => s.replace(/^ipv6:/i, ""))];
    return [...new Set(found)];
}

export function isPrivateIp(ip: string): boolean {
    if (ip.includes(":")) {
        const l = ip.toLowerCase();
        return l === "::1" || l.startsWith("fe80:") || l.startsWith("fc") || l.startsWith("fd");
    }
    const [a = 0, b = 0] = ip.split(".").map(Number);
    return a === 10 || a === 127 || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168) || (a === 169 && b === 254) || (a === 100 && b >= 64 && b <= 127);
}

/**
 * Builds hops in chronological order (oldest first) from Received headers
 * as they appear in the message (newest first). Returns hops and the total time.
 */
export function buildHops(receivedHeaders: string[]): { hops: Hop[]; totalMs: number } {
    const parsed = receivedHeaders.map(parseReceived).reverse();

    let start = NaN;
    let end = NaN;
    let last = NaN;
    let positiveSum = 0;
    for (const p of parsed) {
        if (isNaN(p.time)) continue;
        if (!isNaN(last) && p.time > last) positiveSum += p.time - last;
        if (isNaN(start)) start = p.time;
        end = p.time;
        last = p.time;
    }

    last = NaN;
    const hops: Hop[] = parsed.map((p, i) => {
        const delay = !isNaN(p.time) && !isNaN(last) ? p.time - last : NaN;
        const percent = delay > 0 && positiveSum > 0 ? (100 * delay) / positiveSum : 0;
        if (!isNaN(p.time)) last = p.time;
        return { hop: i + 1, delay, percent, ...p };
    });

    return { hops, totalMs: !isNaN(start) && !isNaN(end) ? end - start : NaN };
}
