import { describe, expect, test } from "vitest";
import { describeIp, parseIpJson, parseTrace, subnetLink, TRACE_URLS } from "../src/myip/ip";

describe("describeIp", () => {
    test("public IPv4", () => {
        expect(describeIp("8.8.8.8")).toEqual({ ip: "8.8.8.8", version: 4, kind: "public", label: "Public (globally routable)" });
    });

    test("private and CGNAT IPv4", () => {
        expect(describeIp("192.168.1.20")?.kind).toBe("private");
        expect(describeIp("100.72.1.1")?.label).toMatch(/CGNAT/);
    });

    test("IPv6 is normalized", () => {
        const r = describeIp("2a00:1450:4001:0829:0000:0000:0000:200e");
        expect(r).toMatchObject({ ip: "2a00:1450:4001:829::200e", version: 6, kind: "public" });
        expect(describeIp("fd12::1")?.kind).toBe("private");
    });

    test("IPv4-mapped IPv6 from a dual-stack socket counts as IPv4", () => {
        expect(describeIp("::ffff:203.0.113.9")).toMatchObject({ ip: "203.0.113.9", version: 4 });
    });

    test("rejects garbage", () => {
        for (const s of ["", "localhost", "1.2.3", "300.1.1.1", "<script>", "1.2.3.4\nX: y", "::g"]) {
            expect(describeIp(s), s).toBeNull();
        }
    });
});

describe("parseTrace", () => {
    test("reads the ip line", () => {
        const trace = "fl=12f34\nh=1.1.1.1\nip=2a02:8388:1:2::1\nts=1797000000.1\nvisit_scheme=https\nloc=AT\n";
        expect(parseTrace(trace)).toMatchObject({ ip: "2a02:8388:1:2::1", version: 6 });
        expect(parseTrace("h=1.1.1.1\r\nip=203.0.113.9\r\n")?.ip).toBe("203.0.113.9");
    });

    test("rejects missing or invalid ip", () => {
        expect(parseTrace("h=1.1.1.1\nloc=AT\n")).toBeNull();
        expect(parseTrace("ip=not-an-ip\n")).toBeNull();
        expect(parseTrace("")).toBeNull();
    });
});

describe("parseIpJson", () => {
    test("valid and invalid bodies", () => {
        expect(parseIpJson({ ip: "203.0.113.9", version: 4 })?.ip).toBe("203.0.113.9");
        expect(parseIpJson({ ip: 42 })).toBeNull();
        expect(parseIpJson(null)).toBeNull();
        expect(parseIpJson("203.0.113.9")).toBeNull();
    });
});

test("helpers", () => {
    expect(TRACE_URLS[4]).toBe("https://1.1.1.1/cdn-cgi/trace");
    expect(new URL(TRACE_URLS[6]).hostname).toBe("[2606:4700:4700::1111]");
    expect(subnetLink(describeIp("203.0.113.9")!)).toBe("/subnet/#q=203.0.113.9%2F32");
    expect(subnetLink(describeIp("2001:db8::1")!)).toBe("/subnet/#q=2001%3Adb8%3A%3A1%2F128");
});
