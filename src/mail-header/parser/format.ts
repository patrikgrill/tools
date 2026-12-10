const dateFmt = new Intl.DateTimeFormat("en-GB", {
    day: "2-digit",
    month: "2-digit",
    year: "numeric",
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
});

export function formatDate(ms: number): string {
    return isNaN(ms) ? "–" : dateFmt.format(new Date(ms));
}

export function formatUtc(ms: number): string {
    return isNaN(ms) ? "" : new Date(ms).toISOString().replace("T", " ").replace(/\.\d+Z$/, " UTC");
}

/** "2 h 5 min 3 s", "0 s", "-4 s"; empty string for NaN. */
export function formatDuration(ms: number): string {
    if (isNaN(ms)) return "";
    const neg = ms < 0;
    let s = Math.round(Math.abs(ms) / 1000);
    const d = Math.floor(s / 86400);
    s -= d * 86400;
    const h = Math.floor(s / 3600);
    s -= h * 3600;
    const m = Math.floor(s / 60);
    s -= m * 60;
    const parts: string[] = [];
    if (d) parts.push(`${d} d`);
    if (h) parts.push(`${h} h`);
    if (m) parts.push(`${m} min`);
    if (s || !parts.length) parts.push(`${s} s`);
    return (neg ? "−" : "") + parts.join(" ");
}

const HEADER_DOCS: Record<string, string> = {
    "accept-language": "https://www.rfc-editor.org/rfc/rfc3282",
    "archived-at": "https://www.rfc-editor.org/rfc/rfc5064",
    "arc-authentication-results": "https://www.rfc-editor.org/rfc/rfc8617#section-4.1.1",
    "arc-message-signature": "https://www.rfc-editor.org/rfc/rfc8617#section-4.1.2",
    "arc-seal": "https://www.rfc-editor.org/rfc/rfc8617#section-4.1.3",
    "authentication-results": "https://www.rfc-editor.org/rfc/rfc8601",
    bcc: "https://www.rfc-editor.org/rfc/rfc5322#section-3.6.3",
    cc: "https://www.rfc-editor.org/rfc/rfc5322#section-3.6.3",
    "content-description": "https://www.rfc-editor.org/rfc/rfc2045#section-8",
    "content-disposition": "https://www.rfc-editor.org/rfc/rfc2183",
    "content-id": "https://www.rfc-editor.org/rfc/rfc2045#section-7",
    "content-language": "https://www.rfc-editor.org/rfc/rfc3282",
    "content-transfer-encoding": "https://www.rfc-editor.org/rfc/rfc2045#section-6",
    "content-type": "https://www.rfc-editor.org/rfc/rfc2045#section-5",
    date: "https://www.rfc-editor.org/rfc/rfc5322#section-3.6.1",
    "dkim-signature": "https://www.rfc-editor.org/rfc/rfc6376",
    from: "https://www.rfc-editor.org/rfc/rfc5322#section-3.6.2",
    "in-reply-to": "https://www.rfc-editor.org/rfc/rfc5322#section-3.6.4",
    "list-help": "https://www.rfc-editor.org/rfc/rfc2369",
    "list-id": "https://www.rfc-editor.org/rfc/rfc2919",
    "list-subscribe": "https://www.rfc-editor.org/rfc/rfc2369",
    "list-unsubscribe": "https://www.rfc-editor.org/rfc/rfc2369",
    "list-unsubscribe-post": "https://www.rfc-editor.org/rfc/rfc8058",
    "message-id": "https://www.rfc-editor.org/rfc/rfc5322#section-3.6.4",
    "mime-version": "https://www.rfc-editor.org/rfc/rfc2045#section-4",
    received: "https://www.rfc-editor.org/rfc/rfc5321#section-4.4",
    "received-spf": "https://www.rfc-editor.org/rfc/rfc7208#section-9.1",
    references: "https://www.rfc-editor.org/rfc/rfc5322#section-3.6.4",
    "reply-to": "https://www.rfc-editor.org/rfc/rfc5322#section-3.6.2",
    "return-path": "https://www.rfc-editor.org/rfc/rfc5322#section-3.6.7",
    sender: "https://www.rfc-editor.org/rfc/rfc5322#section-3.6.2",
    subject: "https://www.rfc-editor.org/rfc/rfc5322#section-3.6.5",
    to: "https://www.rfc-editor.org/rfc/rfc5322#section-3.6.3",
    "x-forefront-antispam-report": "https://learn.microsoft.com/defender-office-365/message-headers-eop-mdo",
    "x-microsoft-antispam": "https://learn.microsoft.com/defender-office-365/message-headers-eop-mdo",
    "x-ms-exchange-organization-scl": "https://learn.microsoft.com/defender-office-365/anti-spam-spam-confidence-level-scl-about",
};

export function docUrl(headerName: string): string | undefined {
    return HEADER_DOCS[headerName.toLowerCase()];
}

/** Only allow http(s) URLs to become links (fixes the Archived-At injection in the original MHA). */
export function safeHttpUrl(value: string): string | undefined {
    const v = value.trim().replace(/^<|>$/g, "");
    try {
        const u = new URL(v);
        return u.protocol === "https:" || u.protocol === "http:" ? u.href : undefined;
    } catch {
        return undefined;
    }
}
