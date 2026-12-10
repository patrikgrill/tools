// Shared behaviour for every page: theme toggle and active navigation link.
import "./site.css";

const SVG_NS = "http://www.w3.org/2000/svg";
const MOON = ["M20 14.5A8 8 0 0 1 9.5 4 8 8 0 1 0 20 14.5z"];
const SUN = ["M12 8a4 4 0 1 0 0 8a4 4 0 1 0 0-8", "M12 2v2", "M12 20v2", "M2 12h2", "M20 12h2", "M4.9 4.9l1.4 1.4", "M17.7 17.7l1.4 1.4", "M4.9 19.1l1.4-1.4", "M17.7 6.3l1.4-1.4"];

type Theme = "light" | "dark";
const root = document.documentElement;
const systemDark = matchMedia("(prefers-color-scheme: dark)");

function storedTheme(): Theme | null {
    try {
        const v = localStorage.getItem("theme");
        return v === "light" || v === "dark" ? v : null;
    } catch {
        return null;
    }
}

export function currentTheme(): Theme {
    return (root.dataset["theme"] as Theme | undefined) ?? (systemDark.matches ? "dark" : "light");
}

function svg(paths: string[]): SVGSVGElement {
    const s = document.createElementNS(SVG_NS, "svg");
    s.setAttribute("viewBox", "0 0 24 24");
    s.setAttribute("aria-hidden", "true");
    for (const d of paths) {
        const p = document.createElementNS(SVG_NS, "path");
        p.setAttribute("d", d);
        s.append(p);
    }
    return s;
}

function renderToggle(btn: HTMLButtonElement) {
    const dark = currentTheme() === "dark";
    btn.replaceChildren(svg(dark ? SUN : MOON));
    btn.title = dark ? "Light theme" : "Dark theme";
    btn.setAttribute("aria-label", btn.title);
}

const saved = storedTheme();
if (saved) root.dataset["theme"] = saved;

const toggle = document.getElementById("theme-toggle") as HTMLButtonElement | null;
if (toggle) {
    renderToggle(toggle);
    toggle.addEventListener("click", () => {
        const next: Theme = currentTheme() === "dark" ? "light" : "dark";
        root.dataset["theme"] = next;
        try {
            localStorage.setItem("theme", next);
        } catch {
            /* storage blocked: theme applies to this page only */
        }
        renderToggle(toggle);
    });
    systemDark.addEventListener("change", () => renderToggle(toggle));
}

// Highlight the navigation entry of the current tool.
const here = location.pathname.replace(/index\.html$/, "");
document.querySelectorAll<HTMLAnchorElement>(".site-nav a").forEach((a) => {
    const target = new URL(a.href).pathname;
    if (target !== "/" && here.startsWith(target)) a.setAttribute("aria-current", "page");
});
