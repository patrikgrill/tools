// Parsing and classification for the "What's my IP" page (no DOM here, so it is testable).
import { classify, fmt, parseIPv4, parseIPv6, type IpVersion } from "../subnet/subnet.js";

export interface IpInfo {
    /** Normalized address (IPv6 compressed). */
    ip: string;
    version: IpVersion;
    kind: "public" | "private" | "special";
    label: string;
}

/** Validates an address string and returns its normalized form and classification. */
export function describeIp(text: string): IpInfo | null {
    const s = text.trim();
    // nginx may report IPv4 clients on a dual-stack socket as ::ffff:a.b.c.d
    const mapped = /^::ffff:(\d{1,3}(?:\.\d{1,3}){3})$/i.exec(s);
    const v4text = mapped ? mapped[1]! : s;
    const v4 = parseIPv4(v4text);
    if (v4 !== null) return { ip: fmt(4, v4), version: 4, ...classify(4, v4) };
    const v6 = s.includes(":") ? parseIPv6(s) : null;
    if (v6 !== null) return { ip: fmt(6, v6), version: 6, ...classify(6, v6) };
    return null;
}

/** Reads the JSON answer of /ip.json ({"ip": "...", "version": 4|6}). */
export function parseIpJson(body: unknown): IpInfo | null {
    if (!body || typeof body !== "object") return null;
    const ip = (body as { ip?: unknown }).ip;
    return typeof ip === "string" ? describeIp(ip) : null;
}

/**
 * Cloudflare's trace endpoint on its resolver addresses. Requesting an IP literal forces the
 * address family, which a dual-stack hostname (such as one behind Cloudflare Tunnel) cannot do.
 * The endpoints send "Access-Control-Allow-Origin: *".
 */
export const TRACE_URLS: Record<IpVersion, string> = {
    4: "https://1.1.1.1/cdn-cgi/trace",
    6: "https://[2606:4700:4700::1111]/cdn-cgi/trace",
};

/** Reads the "ip=" line of a Cloudflare trace ("fl=…\nh=…\nip=203.0.113.9\n…"). */
export function parseTrace(text: string): IpInfo | null {
    const m = /^ip=(.+)$/m.exec(text);
    return m ? describeIp(m[1]!) : null;
}

/** Link target in the subnet calculator for a single address. */
export function subnetLink(info: IpInfo): string {
    return `/subnet/#q=${encodeURIComponent(`${info.ip}/${info.version === 4 ? 32 : 128}`)}`;
}
