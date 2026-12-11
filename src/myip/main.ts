import "../shared/site";
import "./myip.css";
import { describeIp, parseIpJson, parseTrace, subnetLink, TRACE_URLS, type IpInfo } from "./ip";

const $ = <T extends HTMLElement>(id: string) => document.getElementById(id) as T;
const FAMILY_TIMEOUT_MS = 5000;

// ---------- Helpers ----------

let toastTimer = 0;
function notify(msg: string) {
    const toast = $("toast");
    toast.textContent = msg;
    toast.classList.add("show");
    clearTimeout(toastTimer);
    toastTimer = window.setTimeout(() => toast.classList.remove("show"), 2000);
}

async function copy(text: string) {
    try {
        await navigator.clipboard.writeText(text);
        notify(`Copied: ${text}`);
    } catch {
        notify("Copy failed – please check the browser permission.");
    }
}

function el<K extends keyof HTMLElementTagNameMap>(tag: K, cls?: string, text?: string): HTMLElementTagNameMap[K] {
    const e = document.createElement(tag);
    if (cls) e.className = cls;
    if (text !== undefined) e.textContent = text;
    return e;
}

async function fetchTrace(url: string, timeoutMs: number): Promise<IpInfo | null> {
    try {
        const res = await fetch(url, { cache: "no-store", credentials: "omit", referrerPolicy: "no-referrer", signal: AbortSignal.timeout(timeoutMs) });
        if (!res.ok) return null;
        return parseTrace(await res.text());
    } catch {
        return null;
    }
}

async function fetchIp(url: string, timeoutMs: number): Promise<IpInfo | null> {
    try {
        const res = await fetch(url, { cache: "no-store", signal: AbortSignal.timeout(timeoutMs) });
        if (!res.ok) return null;
        return parseIpJson(await res.json());
    } catch {
        return null;
    }
}

// ---------- Hero: the address used for this page ----------

const KIND_BADGE: Record<IpInfo["kind"], string> = { public: "badge-ok", private: "badge-warn", special: "badge-warn" };

function showHero(info: IpInfo) {
    $("hero-kicker").textContent = info.kind === "public" ? `Your public IPv${info.version} address` : `Your IPv${info.version} address`;
    $("hero-ip").textContent = info.ip;
    $("hero-ip").classList.toggle("ip-long", info.ip.length > 20);
    const badges = $("hero-badges");
    badges.replaceChildren(
        el("span", `badge ${KIND_BADGE[info.kind]}`, info.kind === "public" ? "Public" : info.label),
        el("span", "badge", `IPv${info.version}`),
    );
    const copyBtn = $<HTMLButtonElement>("copy-ip");
    copyBtn.disabled = false;
    copyBtn.onclick = () => copy(info.ip);
    const link = $<HTMLAnchorElement>("subnet-link");
    link.href = subnetLink(info);
    link.hidden = false;
    $("preferred").textContent = `IPv${info.version}`;
}

function showHeroError() {
    $("hero-ip").textContent = "unknown";
    const err = $("hero-error");
    err.hidden = false;
    err.textContent = "Your address could not be determined. The /ip.json endpoint is provided by the server (nginx in the Docker image).";
}

// ---------- Connectivity per address family ----------

function showFamily(version: 4 | 6, info: IpInfo | null) {
    const dot = $(`v${version}-dot`);
    const text = $(`v${version}-ip`);
    dot.className = `dot ${info ? "dot-ok" : "dot-off"}`;
    text.textContent = info ? info.ip : "not detected";
    text.title = info ? "" : `No answer over IPv${version}: your connection probably has no IPv${version}.`;
    text.classList.toggle("muted", !info);
}

async function checkFamilies(current: IpInfo | null): Promise<IpInfo | null> {
    const [v4, v6] = await Promise.all(([4, 6] as const).map((v) => fetchTrace(TRACE_URLS[v], FAMILY_TIMEOUT_MS)));
    // The address this server saw counts for its family even if Cloudflare is unreachable.
    showFamily(4, v4?.version === 4 ? v4 : current?.version === 4 ? current : null);
    showFamily(6, v6?.version === 6 ? v6 : current?.version === 6 ? current : null);
    return (v6?.version === 6 ? v6 : null) ?? (v4?.version === 4 ? v4 : null);
}

// ---------- Browser info ----------

function browserInfo(): [string, string][] {
    const nav = navigator as Navigator & { globalPrivacyControl?: boolean };
    const tz = Intl.DateTimeFormat().resolvedOptions().timeZone;
    const offset = -new Date().getTimezoneOffset();
    const sign = offset >= 0 ? "+" : "−";
    const utc = `UTC${sign}${String(Math.floor(Math.abs(offset) / 60)).padStart(2, "0")}:${String(Math.abs(offset) % 60).padStart(2, "0")}`;
    return [
        ["User agent", nav.userAgent],
        ["Languages", (nav.languages?.length ? nav.languages : [nav.language]).join(", ")],
        ["Time zone", `${tz} (${utc})`],
        ["Screen", `${screen.width} × ${screen.height}, ${Math.round(devicePixelRatio * 100) / 100}× pixel ratio`],
        ["Do Not Track / GPC", `${nav.doNotTrack === "1" ? "on" : "off"} / ${nav.globalPrivacyControl ? "on" : "off"}`],
        ["Cookies", nav.cookieEnabled ? "enabled" : "disabled"],
    ];
}

function showBrowserInfo() {
    $("browser-info").replaceChildren(
        ...browserInfo().map(([k, v]) => {
            const tr = el("tr");
            tr.append(el("th", undefined, k), el("td", k === "User agent" || k === "Languages" ? "mono wrap" : "wrap", v));
            return tr;
        }),
    );
}

// ---------- Command line ----------

function showCli(current: IpInfo | null) {
    const host = location.hostname === "localhost" || describeIp(location.hostname) ? __SITE_DOMAIN__ : location.host;
    const rows: [string, string][] = [
        [`curl ${host}/ip`, current?.ip ?? "your address"],
        [`curl -4 ${host}/ip`, "force IPv4"],
        [`curl -6 ${host}/ip`, "force IPv6"],
        [`curl ${host}/ip.json`, current ? JSON.stringify({ ip: current.ip, version: current.version }) : '{"ip":…,"version":…}'],
    ];
    $("cli").replaceChildren(
        ...rows.map(([cmd, out]) => {
            const b = el("button", "cli-row");
            b.type = "button";
            b.title = "Copy command";
            b.append(el("code", undefined, cmd), el("span", "cli-out mono", out));
            b.addEventListener("click", () => copy(cmd));
            return b;
        }),
    );
}

// ---------- Start ----------

async function start() {
    showBrowserInfo();
    showCli(null);
    const current = await fetchIp("/ip.json", 8000);
    if (current) showHero(current);
    showCli(current);
    const fallback = await checkFamilies(current);
    // Without the server endpoint (e.g. a plain static host) show what Cloudflare saw.
    if (!current) {
        if (fallback) {
            showHero(fallback);
            $("preferred").textContent = "–";
        } else showHeroError();
    }
}

void start();
