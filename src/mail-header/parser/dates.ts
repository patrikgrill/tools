// Tolerant date parsing for e-mail headers. Ported from Microsoft MHA (dates.ts, MIT),
// without the dayjs dependency.

/** Parses a header date. Returns epoch milliseconds or NaN. */
export function parseDate(input: string): number {
    let date = input.trim();
    // Engines happily turn garbage into a date: require at least a time or a 4-digit year.
    if (!/\d{1,2}:\d{2}|\b\d{4}\b/.test(date)) return NaN;

    // Normalise ISO-ish dates: 2018-01-28 -> 01/28/2018, 28-01-2018 -> 28/01/2018
    date = date.replace(/\s*(\d{4})-(\d{1,2})-(\d{1,2})/g, " $2/$3/$1");
    date = date.replace(/\s*(\d{1,2})-(\d{1,2})-(\d{4})/g, " $1/$2/$3");

    // Remove comments such as "(CEST)" or "(envelope-from <...>)"; they confuse some parsers.
    date = date.replace(/\([^)]*\)/g, " ").replace(/\s+/g, " ").trim();

    // Without an explicit offset the date would be read as local time: assume UTC.
    const hasOffset = /[+-]\d{4}\b/.test(date) || /\b(GMT|UTC|Z)\b/i.test(date);
    const original = date;
    if (!hasOffset) date += " +0000";

    // Strip fractional seconds (not every engine accepts them) and add them back afterwards.
    let millis = 0;
    const frac = /(\d{1,2}:\d{2}:\d{2})\.(\d+)/.exec(date);
    if (frac) {
        millis = Math.floor(parseFloat("0." + frac[2]) * 1000);
        date = date.replace(/(\d{1,2}:\d{2}:\d{2})\.\d+/, "$1");
    }

    let t = Date.parse(date);
    if (isNaN(t) && !hasOffset) t = Date.parse(original + " 00:00:00 +0000");
    return isNaN(t) ? NaN : t + millis;
}
