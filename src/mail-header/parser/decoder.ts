// RFC 2047 encoded-word decoding ("=?charset?B|Q?text?=").
// Ported from Microsoft MHA (src/Scripts/2047.ts, MIT), using the built-in TextDecoder.

interface Block {
    charset?: string;
    type?: "B" | "Q";
    text: string;
}

const ENCODED_WORD = /=\?([^?]*)\?([BbQq])\?([^?]*)\?=/;

function splitToBlocks(buffer: string): Block[] {
    const blocks: Block[] = [];
    let rest = buffer;
    while (rest.length) {
        const m = ENCODED_WORD.exec(rest);
        if (!m) {
            blocks.push({ text: rest });
            break;
        }
        if (m.index > 0) blocks.push({ text: rest.slice(0, m.index) });
        blocks.push({
            charset: m[1] ?? "",
            type: (m[2] ?? "").toUpperCase() as "B" | "Q",
            text: m[3] ?? "",
        });
        rest = rest.slice(m.index + m[0].length);
    }
    return blocks;
}

function normalizeCharset(charset: string): string {
    // RFC 2231 language suffix: US-ASCII*EN
    const c = charset.split("*")[0] ?? charset;
    return c.toUpperCase() === "UTF 8" ? "UTF-8" : c;
}

export function decodeBytes(charset: string, bytes: number[]): string {
    let decoder: TextDecoder;
    try {
        decoder = new TextDecoder(normalizeCharset(charset));
    } catch {
        decoder = new TextDecoder("utf-8");
    }
    return decoder.decode(new Uint8Array(bytes));
}

const BASE64 = /^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/;

export function decodeBase64(charset: string, input: string): string {
    if (!input) return input;
    if (BASE64.test(input)) {
        try {
            const bin = atob(input);
            const bytes = Array.from(bin, (ch) => ch.charCodeAt(0));
            return decodeBytes(charset, bytes);
        } catch {
            /* fall through */
        }
    }
    return `=?${charset}?B?${input}?=`;
}

/** Decodes =XX hex sequences (as used in Q encoding); other characters are kept as-is. */
export function decodeHex(charset: string, text: string): string {
    const out: string[] = [];
    let pending: number[] = [];
    const flush = () => {
        if (pending.length) out.push(decodeBytes(charset, pending));
        pending = [];
    };
    for (let i = 0; i < text.length; i++) {
        const ch = text[i] as string;
        const hex = text.slice(i + 1, i + 3);
        if (ch === "=" && /^[0-9a-fA-F]{2}$/.test(hex)) {
            pending.push(parseInt(hex, 16));
            i += 2;
        } else {
            flush();
            out.push(ch);
        }
    }
    flush();
    return out.join("");
}

export function decodeQuoted(charset: string, input: string): string {
    if (!input) return input;
    try {
        // Q encoding allows "_" as a replacement for space.
        return decodeHex(charset, input.replace(/_/g, " "));
    } catch {
        return `=?${charset}?Q?${input}?=`;
    }
}

export function decode2047(buffer: string): string {
    // Whitespace between adjacent encoded words is ignored per RFC.
    const blocks = splitToBlocks(buffer.replace(/\?=\s+=\?/g, "?==?"));

    // Adjacent Q blocks of the same charset may split a multi-byte sequence: merge them.
    const merged: Block[] = [];
    for (const b of blocks) {
        const prev = merged[merged.length - 1];
        if (prev && b.type && prev.type === b.type && prev.charset === b.charset && b.type === "Q") {
            prev.text += b.text;
        } else {
            merged.push({ ...b });
        }
    }

    return merged
        .map((b) => {
            if (b.type === "B") return decodeBase64(b.charset ?? "", b.text);
            if (b.type === "Q") return decodeQuoted(b.charset ?? "", b.text);
            return b.text;
        })
        .join("");
}
