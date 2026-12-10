// Splitting raw header text into individual (unfolded, decoded) headers.
// Ported from Microsoft MHA (HeaderModel.GetHeaderList, MIT).
import { decode2047 } from "./decoder";

export interface Header {
    name: string;
    value: string;
}

export function splitHeaders(raw: string): Header[] {
    const lines = raw.split(/[\n\r]+/);
    const list: Header[] = [];
    let prev: Header | undefined;

    for (let line of lines) {
        if (line === "") continue;

        // A header is recognised when the first colon comes before any white space.
        // Folding white space is often lost when copying, so we use this heuristic
        // instead of strictly honouring it.
        const m = /^([\w\-.]*?): ?(.*)/.exec(line);

        // A folded Received date line like "16:20:05 -0400" would look like a header:
        // exclude "headers" that consist only of 1 or 2 digits.
        if (m && m[1] && !/^\d{1,2}$/.test(m[1])) {
            prev = { name: m[1], value: m[2] ?? "" };
            list.push(prev);
        } else if (prev) {
            // Continuation line: collapse folding whitespace to a single space.
            line = line.replace(/^\s+/, "");
            if (!line) continue;
            prev.value += (prev.value ? " " : "") + line;
        } else if (/\S/.test(line)) {
            prev = { name: "", value: line };
            list.push(prev);
        }
    }

    for (const h of list) {
        h.value = decode2047(h.value).replace(/\0/g, "").replace(/[\n\r]+$/, "");
    }
    return list;
}

/** Returns all values of a header (case-insensitive), in order of appearance. */
export function findAll(headers: Header[], name: string): string[] {
    const n = name.toLowerCase();
    return headers.filter((h) => h.name.toLowerCase() === n).map((h) => h.value);
}

export function findFirst(headers: Header[], name: string): string | undefined {
    return findAll(headers, name)[0];
}
