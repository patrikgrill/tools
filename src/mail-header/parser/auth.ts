// Authentication-Results (RFC 8601), Received-SPF (RFC 7208) and DKIM-Signature parsing.
import { findAll, type Header } from "./headers";

export interface AuthResult {
    method: string;
    result: string;
    comment: string;
    props: Record<string, string>;
    /** Which header the result came from */
    source: string;
}

export interface AuthSummary {
    spf?: AuthResult;
    dkim: AuthResult[];
    dmarc?: AuthResult;
    arc?: AuthResult;
    compauth?: AuthResult;
    /** Every parsed result, in header order */
    all: AuthResult[];
    dkimSignatures: { domain: string; selector: string; algorithm: string }[];
}

/** Splits on ";" outside of parentheses and quotes. */
function splitTopLevel(s: string): string[] {
    const parts: string[] = [];
    let depth = 0;
    let quoted = false;
    let cur = "";
    for (const ch of s) {
        if (ch === '"' && depth === 0) quoted = !quoted;
        if (!quoted) {
            if (ch === "(") depth++;
            else if (ch === ")" && depth > 0) depth--;
        }
        if (ch === ";" && depth === 0 && !quoted) {
            parts.push(cur);
            cur = "";
        } else {
            cur += ch;
        }
    }
    parts.push(cur);
    return parts.map((p) => p.trim()).filter(Boolean);
}

function extractComments(s: string): { text: string; comment: string } {
    const comments: string[] = [];
    let text = "";
    let depth = 0;
    let cur = "";
    for (const ch of s) {
        if (ch === "(") {
            if (depth > 0) cur += ch;
            depth++;
        } else if (ch === ")" && depth > 0) {
            depth--;
            if (depth === 0) {
                comments.push(cur.trim());
                cur = "";
                text += " ";
            } else cur += ch;
        } else if (depth > 0) cur += ch;
        else text += ch;
    }
    return { text: text.replace(/\s+/g, " ").trim(), comment: comments.join("; ") };
}

export function parseAuthenticationResults(value: string, source = "Authentication-Results"): AuthResult[] {
    const parts = splitTopLevel(value);
    if (!parts.length) return [];

    // The first part is the authserv-id (optionally followed by a version), unless it already is a result.
    if (!/^[a-z0-9_.-]+\s*=/i.test(extractComments(parts[0] ?? "").text)) parts.shift();

    const results: AuthResult[] = [];
    for (const part of parts) {
        const { text, comment } = extractComments(part);
        const m = /^([a-z0-9_-]+)\s*=\s*([a-z0-9_-]+)/i.exec(text);
        if (!m) continue;
        const props: Record<string, string> = {};
        const rest = text.slice(m[0].length);
        for (const pm of rest.matchAll(/([a-z0-9_-]+(?:\.[a-z0-9_-]+)?)\s*=\s*("[^"]*"|[^\s;]+)/gi)) {
            props[(pm[1] ?? "").toLowerCase()] = (pm[2] ?? "").replace(/^"|"$/g, "");
        }
        if (m[1]?.toLowerCase() === "none" && !rest.trim()) continue; // "none" = no results
        results.push({ method: (m[1] ?? "").toLowerCase(), result: (m[2] ?? "").toLowerCase(), comment, props, source });
    }
    return results;
}

export function parseReceivedSpf(value: string): AuthResult | undefined {
    const m = /^\s*([a-z]+)\b/i.exec(value);
    if (!m) return undefined;
    const { text, comment } = extractComments(value.slice(m[0].length));
    const props: Record<string, string> = {};
    for (const pm of text.matchAll(/([a-z-]+)=("[^"]*"|[^\s;]+)/gi)) {
        props[(pm[1] ?? "").toLowerCase()] = (pm[2] ?? "").replace(/^"|"$/g, "");
    }
    return { method: "spf", result: (m[1] ?? "").toLowerCase(), comment, props, source: "Received-SPF" };
}

export function parseDkimSignature(value: string): { domain: string; selector: string; algorithm: string } {
    const tags: Record<string, string> = {};
    for (const part of value.split(";")) {
        const i = part.indexOf("=");
        if (i > 0) tags[part.slice(0, i).trim().toLowerCase()] = part.slice(i + 1).replace(/\s+/g, "");
    }
    return { domain: tags["d"] ?? "", selector: tags["s"] ?? "", algorithm: tags["a"] ?? "" };
}

export function summarizeAuth(headers: Header[]): AuthSummary {
    // Headers are listed newest first, so the first Authentication-Results header is the one
    // added by the final receiving system - the most relevant one. Each header is kept as its
    // own group so results from different systems are never mixed.
    const groups = findAll(headers, "Authentication-Results").map((v) => parseAuthenticationResults(v));
    const arcGroups = findAll(headers, "ARC-Authentication-Results").map((v) =>
        // "i=1; authserv-id; spf=pass ..."
        parseAuthenticationResults(v.replace(/^s*is*=s*d+s*;/i, ""), "ARC-Authentication-Results"),
    );

    const groupWith = (method: string) => groups.find((g) => g.some((r) => r.method === method));
    const first = (method: string) => groupWith(method)?.find((r) => r.method === method);

    let spf = first("spf");
    const receivedSpf = findAll(headers, "Received-SPF")[0];
    if (!spf && receivedSpf) spf = parseReceivedSpf(receivedSpf);

    const arcFromArcHeaders = arcGroups.flat().find((r) => r.method === "arc");

    return {
        spf,
        dkim: groupWith("dkim")?.filter((r) => r.method === "dkim") ?? [],
        dmarc: first("dmarc"),
        arc: first("arc") ?? arcFromArcHeaders,
        compauth: first("compauth"),
        all: [...groups.flat(), ...arcGroups.flat(), ...(spf?.source === "Received-SPF" ? [spf] : [])],
        dkimSignatures: findAll(headers, "DKIM-Signature").map(parseDkimSignature),
    };
}
