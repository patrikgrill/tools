// Tiny DOM builder. Everything goes through textContent / setAttribute, never innerHTML,
// so header content can never be interpreted as markup.

type Child = Node | string | number | null | undefined | false | Child[];
type Attrs = Record<string, string | number | boolean | undefined | null | EventListener>;

function append(parent: Node, child: Child): void {
    if (child === null || child === undefined || child === false) return;
    if (Array.isArray(child)) {
        child.forEach((c) => append(parent, c));
    } else if (child instanceof Node) {
        parent.appendChild(child);
    } else {
        parent.appendChild(document.createTextNode(String(child)));
    }
}

export function h<K extends keyof HTMLElementTagNameMap>(tag: K, attrs?: Attrs | null, ...children: Child[]): HTMLElementTagNameMap[K] {
    const el = document.createElement(tag);
    if (attrs) {
        for (const [k, v] of Object.entries(attrs)) {
            if (v === undefined || v === null || v === false) continue;
            if (k.startsWith("on") && typeof v === "function") {
                el.addEventListener(k.slice(2).toLowerCase(), v);
            } else if (k === "class") {
                el.className = String(v);
            } else {
                el.setAttribute(k, v === true ? "" : String(v));
            }
        }
    }
    append(el, children);
    return el;
}

const SVG_NS = "http://www.w3.org/2000/svg";

/** Builds an inline SVG icon from path data (24x24 viewBox, stroke style). */
export function icon(paths: string[], cls = "icon"): SVGSVGElement {
    const svg = document.createElementNS(SVG_NS, "svg");
    svg.setAttribute("viewBox", "0 0 24 24");
    svg.setAttribute("class", cls);
    svg.setAttribute("aria-hidden", "true");
    for (const d of paths) {
        const p = document.createElementNS(SVG_NS, "path");
        p.setAttribute("d", d);
        svg.appendChild(p);
    }
    return svg;
}

export function clear(el: Element): void {
    while (el.firstChild) el.removeChild(el.firstChild);
}
