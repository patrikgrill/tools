import "../shared/site";
import "./styles.css";
import { analyze, type Analysis } from "./parser/analyze";
import { toJson, toMarkdown, toText } from "./parser/report";
import { SAMPLE_HEADERS } from "./sample";
import { clear, h, icon } from "./ui/dom";
import { ICONS } from "./ui/icons";
import { renderAllHeaders, renderAntispam, renderAuth, renderSummary, renderTimeline, renderVerdict } from "./ui/render";

const $ = <T extends HTMLElement>(id: string) => document.getElementById(id) as T;

const input = $<HTMLTextAreaElement>("headers");
const results = $<HTMLElement>("results");
const output = $<HTMLElement>("output");
const toast = $<HTMLElement>("toast");

let current: Analysis | null = null;

// ---------- Helpers ----------
let toastTimer = 0;
function notify(msg: string) {
    toast.textContent = msg;
    toast.classList.add("show");
    clearTimeout(toastTimer);
    toastTimer = window.setTimeout(() => toast.classList.remove("show"), 2200);
}

async function copy(text: string, msg: string) {
    try {
        await navigator.clipboard.writeText(text);
        notify(msg);
    } catch {
        notify("Copy failed – please check the browser permission.");
    }
}

function download(name: string, mime: string, content: string) {
    const url = URL.createObjectURL(new Blob([content], { type: mime }));
    const a = h("a", { href: url, download: name });
    document.body.append(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
}

function fileStamp() {
    return new Date().toISOString().slice(0, 16).replace(/[:T]/g, "-");
}

// ---------- Main flow ----------
function run() {
    const raw = input.value;
    if (!raw.trim()) {
        notify("Please paste message headers first.");
        input.focus();
        return;
    }
    current = analyze(raw);
    clear(output);
    if (!current.headers.length) {
        output.append(h("section", { class: "card" }, h("p", null, "No headers were found in the input.")));
    } else {
        output.append(
            h("div", { class: "grid-2" }, renderVerdict(current), renderAuth(current)),
            ...[renderSummary(current), renderTimeline(current), renderAntispam(current.forefront), renderAntispam(current.microsoft), renderAllHeaders(current)].filter(
                (x): x is HTMLElement => !!x,
            ),
            h("details", { class: "card raw" }, h("summary", null, "Show original headers"), h("pre", { class: "mono" }, raw.replace(/\r\n?/g, "\n"))),
        );
    }
    results.hidden = false;
    $<HTMLButtonElement>("clear").hidden = false;
    results.scrollIntoView({ behavior: "smooth", block: "start" });
}

function reset() {
    input.value = "";
    current = null;
    clear(output);
    results.hidden = true;
    $<HTMLButtonElement>("clear").hidden = true;
    input.focus();
}

$("analyze").addEventListener("click", run);
$("clear").addEventListener("click", reset);
$("sample").addEventListener("click", () => {
    input.value = SAMPLE_HEADERS;
    run();
});
input.addEventListener("keydown", (e) => {
    if (e.key === "Enter" && (e.ctrlKey || e.metaKey)) {
        e.preventDefault();
        run();
    }
});

// Drop a text/.eml file onto the input: only the header part is used.
input.addEventListener("dragover", (e) => e.preventDefault());
input.addEventListener("drop", async (e) => {
    const file = e.dataTransfer?.files[0];
    if (!file) return;
    e.preventDefault();
    const text = await file.text();
    const end = text.search(/\r?\n\r?\n/);
    input.value = end > 0 ? text.slice(0, end) : text;
    run();
});

$("copy-report").addEventListener("click", () => current && copy(toText(current), "Report copied to the clipboard."));
$("dl-md").addEventListener("click", () => current && download(`header-analysis-${fileStamp()}.md`, "text/markdown;charset=utf-8", toMarkdown(current)));
$("dl-json").addEventListener("click", () => current && download(`header-analysis-${fileStamp()}.json`, "application/json", toJson(current)));
$("print").addEventListener("click", () => {
    // Open all collapsible sections for printing.
    output.querySelectorAll("details").forEach((d) => (d.open = true));
    window.print();
});

// Static icons in the markup
document.querySelectorAll<HTMLElement>("[data-icon]").forEach((el) => {
    const name = el.dataset["icon"] as keyof typeof ICONS;
    if (ICONS[name]) el.prepend(icon(ICONS[name]));
});
