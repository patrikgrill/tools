// Microsoft 365 anti-spam headers (X-Forefront-Antispam-Report, X-Microsoft-Antispam).
// Parsing ported from Microsoft MHA (Antispam.ts, MIT); value explanations added from
// https://learn.microsoft.com/defender-office-365/message-headers-eop-mdo
import type { Severity } from "./types";

export interface AntispamField {
    key: string;
    label: string;
    value: string;
    meaning?: string;
    severity?: Severity;
}

export interface AntispamReport {
    header: string;
    fields: AntispamField[];
    raw: string;
}

/** Parses "KEY:value;KEY:value;" into an ordered map. */
export function parseKeyValueReport(report: string): Map<string, string> {
    const map = new Map<string, string>();
    let r = report.replace(/\(null\)/g, "") + ";";
    r = r.replace(/;+/g, ";");
    for (const m of r.matchAll(/(.*?):(.*?);/g)) {
        const key = (m[1] ?? "").trim();
        if (key && !map.has(key.toUpperCase())) map.set(key.toUpperCase(), (m[2] ?? "").trim());
    }
    return map;
}

const LABELS: Record<string, string> = {
    ARC: "ARC protocol",
    CTRY: "Country/region",
    LANG: "Language",
    SCL: "Spam Confidence Level (SCL)",
    PCL: "Phishing Confidence Level (PCL)",
    BCL: "Bulk Complaint Level (BCL)",
    SFV: "Spam filter verdict (SFV)",
    IPV: "IP filter verdict (IPV)",
    H: "HELO/EHLO",
    PTR: "PTR record",
    CIP: "Connecting IP address",
    CAT: "Protection policy category (CAT)",
    SFTY: "Phishing flag (SFTY)",
    SRV: "Bulk status (SRV)",
    "X-CUSTOMSPAM": "Advanced spam filter (ASF)",
    SFS: "Spam rules (SFS)",
    DIR: "Direction",
    SFP: "Spam filter policy (SFP)",
    CIPCHK: "IP check",
    RULEID: "Rule ID",
    SPF: "SPF",
    DKIM: "DKIM",
    DMARC: "DMARC",
};

type Explained = { meaning: string; severity: Severity };

const SFV: Record<string, Explained> = {
    BLK: { meaning: "Sender is on the recipient's blocked senders list", severity: "fail" },
    NSPM: { meaning: "Not spam, delivered to the inbox", severity: "pass" },
    SFE: { meaning: "Sender is on the recipient's safe senders list, filtering skipped", severity: "info" },
    SKA: { meaning: "Sender is on an allow list in the anti-spam policy, filtering skipped", severity: "info" },
    SKB: { meaning: "Sender is on a block list in the anti-spam policy, marked as spam", severity: "fail" },
    SKI: { meaning: "Intra-organization message, filtering skipped", severity: "info" },
    SKN: { meaning: "Marked as not spam before filtering (e.g. mail flow rule)", severity: "info" },
    SKQ: { meaning: "Released from quarantine", severity: "warn" },
    SKS: { meaning: "Marked as spam before filtering (e.g. mail flow rule)", severity: "warn" },
    SPM: { meaning: "Classified as spam by the spam filter", severity: "fail" },
};

const CAT: Record<string, Explained> = {
    AMP: { meaning: "Anti-Malware", severity: "fail" },
    BULK: { meaning: "Bulk email", severity: "info" },
    DIMP: { meaning: "Domain impersonation", severity: "fail" },
    FTBP: { meaning: "Common attachments filter", severity: "fail" },
    GIMP: { meaning: "Mailbox intelligence impersonation", severity: "fail" },
    HPHSH: { meaning: "High confidence phishing", severity: "fail" },
    HPHISH: { meaning: "High confidence phishing", severity: "fail" },
    HSPM: { meaning: "High confidence spam", severity: "fail" },
    INTOS: { meaning: "Intra-organization phishing", severity: "fail" },
    MALW: { meaning: "Malware", severity: "fail" },
    NONE: { meaning: "No policy applied", severity: "pass" },
    OSPM: { meaning: "Outbound spam", severity: "warn" },
    PHSH: { meaning: "Phishing", severity: "fail" },
    SAP: { meaning: "Safe Attachments", severity: "fail" },
    SPM: { meaning: "Spam", severity: "warn" },
    SPOOF: { meaning: "Spoofing", severity: "fail" },
    UIMP: { meaning: "User impersonation", severity: "fail" },
};

const IPV: Record<string, Explained> = {
    CAL: { meaning: "IP is on an allow list, filtering skipped", severity: "info" },
    NLI: { meaning: "IP is not on any reputation list", severity: "pass" },
};

function explainScl(v: string): Explained | undefined {
    const n = parseInt(v, 10);
    if (isNaN(n)) return undefined;
    if (n === -1) return { meaning: "Spam filtering skipped (trusted sender or internal)", severity: "info" };
    if (n <= 1) return { meaning: "Not spam", severity: "pass" };
    if (n <= 4) return { meaning: "Not spam (low score)", severity: "pass" };
    if (n <= 6) return { meaning: "Spam", severity: "warn" };
    return { meaning: "High confidence spam", severity: "fail" };
}

function explainBcl(v: string): Explained | undefined {
    const n = parseInt(v, 10);
    if (isNaN(n)) return undefined;
    if (n === 0) return { meaning: "Not from a bulk sender", severity: "pass" };
    if (n <= 3) return { meaning: "Bulk sender with few complaints", severity: "info" };
    if (n <= 7) return { meaning: "Bulk sender with mixed complaints", severity: "info" };
    return { meaning: "Bulk sender with many complaints", severity: "warn" };
}

function explainPcl(v: string): Explained | undefined {
    const n = parseInt(v, 10);
    if (isNaN(n)) return undefined;
    if (n <= 3) return { meaning: "Probably not phishing", severity: "pass" };
    return { meaning: "Probably phishing", severity: "warn" };
}

function explainSrv(v: string): Explained | undefined {
    if (v.toUpperCase() === "BULK") return { meaning: "Detected as bulk email", severity: "info" };
    return undefined;
}

function explainSfty(v: string): Explained | undefined {
    if (!v) return undefined;
    if (v.startsWith("9.19")) return { meaning: "Domain impersonation detected", severity: "fail" };
    if (v.startsWith("9.20")) return { meaning: "User impersonation detected", severity: "fail" };
    if (v.startsWith("9.25")) return { meaning: "First contact (safety tip)", severity: "info" };
    if (v.startsWith("9.1")) return { meaning: "Phishing flag", severity: "warn" };
    return undefined;
}

export function explain(key: string, value: string): Explained | undefined {
    const v = value.trim();
    switch (key) {
        case "SFV": return SFV[v.toUpperCase()];
        case "CAT": return CAT[v.toUpperCase()];
        case "IPV": return IPV[v.toUpperCase()];
        case "SCL": return explainScl(v);
        case "BCL": return explainBcl(v);
        case "PCL": return explainPcl(v);
        case "SRV": return explainSrv(v);
        case "SFTY": return explainSfty(v);
        default: return undefined;
    }
}

export function buildReport(header: string, raw: string): AntispamReport {
    const map = parseKeyValueReport(raw);
    const fields: AntispamField[] = [];
    for (const [key, value] of map) {
        const e = explain(key, value);
        fields.push({ key, label: LABELS[key] ?? key, value, meaning: e?.meaning, severity: e?.severity });
    }
    return { header, fields, raw };
}
