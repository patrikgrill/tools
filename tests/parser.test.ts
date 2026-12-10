import { describe, expect, test } from "vitest";
import { analyze, domainOf, orgDomain } from "../src/mail-header/parser/analyze";
import { buildReport } from "../src/mail-header/parser/antispam";
import { parseAuthenticationResults, parseReceivedSpf, summarizeAuth } from "../src/mail-header/parser/auth";
import { parseDate } from "../src/mail-header/parser/dates";
import { formatDuration, safeHttpUrl } from "../src/mail-header/parser/format";
import { splitHeaders } from "../src/mail-header/parser/headers";
import { buildHops, extractIps, isPrivateIp, parseReceived } from "../src/mail-header/parser/received";
import { toMarkdown, toText } from "../src/mail-header/parser/report";
import { SAMPLE_HEADERS } from "../src/mail-header/sample";

describe("received (cases from MHA ut-Received)", () => {
    const h1 =
        "from BN3NAM04HT205.eop-NAM04.prod.protection.outlook.com (2a01:111:e400:c418::34) by SN1PR16MB0494.namprd16.prod.outlook.com with HTTPS via SN1PR15CA0024.NAMPRD15.PROD.OUTLOOK.COM; Sat, 21 Apr 2018 03:01:33 +0000";
    const h2 =
        "from BN3NAM04FT003.eop-NAM04.prod.protection.outlook.com (10.152.92.53) by BN3NAM04HT205.eop-NAM04.prod.protection.outlook.com (10.152.93.134) with Microsoft SMTP Server (version=TLS1_2, cipher=TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA384_P384) id 15.20.696.11; Sat, 21 Apr 2018 03:01:32 +0000";
    const h3 =
        "from vmta6.response.nfcu.org (199.204.166.217) by BN3NAM04FT003.mail.protection.outlook.com (10.152.92.112) with Microsoft SMTP Server id 15.20.696.11 via Frontend Transport; Sat, 21 Apr 2018 03:01:32 +0000";
    const h4 =
        "from localhost (10.0.22.21) by vmta6.response.nfcu.org (PowerMTA(TM) v3.5r17) id hrakoo0lrlgv for <sgriffin@outlook.com>; Fri, 20 Apr 2018 17:51:19 -0400 (envelope-from <abuse@response.nfcu.org>)";

    const { hops, totalMs } = buildHops([h1, h2, h3, h4]);

    test("total time", () => {
        expect(formatDuration(totalMs)).toBe("5 h 10 min 14 s");
    });

    test("oldest hop first", () => {
        expect(hops[0]).toMatchObject({
            hop: 1,
            from: "localhost (10.0.22.21)",
            by: "vmta6.response.nfcu.org (PowerMTA(TM) v3.5r17)",
            id: "hrakoo0lrlgv",
            for: "<sgriffin@outlook.com>",
            time: 1524261079000,
        });
        expect(hops[0]?.delay).toBeNaN();
    });

    test("delays and percentages", () => {
        expect(hops[1]).toMatchObject({ via: "Frontend Transport", with: "Microsoft SMTP Server", delay: 18613000 });
        expect(hops[1]?.percent).toBeCloseTo(99.99462769958096, 8);
        expect(hops[2]?.delay).toBe(0);
        expect(hops[3]).toMatchObject({ delay: 1000, by: "SN1PR16MB0494.namprd16.prod.outlook.com", via: "SN1PR15CA0024.NAMPRD15.PROD.OUTLOOK.COM" });
        expect(hops[3]?.percent).toBeCloseTo(0.0053723004190394325, 10);
    });

    test("encryption detection", () => {
        expect(hops[2]?.encryption).toBe("tls");
        expect(hops[3]?.encryption).toBe("internal");
        expect(parseReceived("from a.example (a.example [198.51.100.1]) by b.example with ESMTP id 1; Mon, 1 Jan 2024 00:00:00 +0000").encryption).toBe("plain");
        expect(parseReceived("from a.example by b.example with ESMTPS id 1; Mon, 1 Jan 2024 00:00:00 +0000").encryption).toBe("tls");
    });

    test("postfix and qmail quirks", () => {
        const pf = parseReceived("by example.com (Postfix, from userid 1001) id 1234ABCD; Thu, 21 Aug 2014 12:12:48 +0200 (CEST)");
        expect(pf.by).toBe("example.com (Postfix, from userid 1001)");
        expect(pf.id).toBe("1234ABCD");
        expect(pf.time).toBe(Date.UTC(2014, 7, 21, 10, 12, 48));
        const qm = parseReceived("(qmail 10876 invoked from network); 24 Aug 2014 16:13:38 -0000");
        expect(qm.by).toBe("qmail 10876 invoked from network");
        expect(qm.time).toBe(Date.UTC(2014, 7, 24, 16, 13, 38));
    });

    test("date without semicolon (SendGrid style)", () => {
        const r = parseReceived("by filter0225p1mdw1.sendgrid.net with SMTP id 2YXU0GbtSFq3vTDkh-tpYA Wed, 23 Mar 2016 21:46:17 +0000 (UTC)");
        expect(r.id).toBe("2YXU0GbtSFq3vTDkh-tpYA");
        expect(r.time).toBe(Date.UTC(2016, 2, 23, 21, 46, 17));
    });

    test("ip extraction", () => {
        expect(extractIps("mail.example (mail.example [203.0.113.5])")).toEqual(["203.0.113.5"]);
        expect(extractIps("x (2a01:111:e400:c418::34)")).toEqual(["2a01:111:e400:c418::34"]);
        expect(extractIps("version 15.20.696.11")).toEqual([]); // 696 is not an octet
        expect(isPrivateIp("10.1.2.3")).toBe(true);
        expect(isPrivateIp("172.20.0.1")).toBe(true);
        expect(isPrivateIp("203.0.113.5")).toBe(false);
    });
});

describe("dates", () => {
    test("various formats", () => {
        expect(parseDate("Sat, 21 Apr 2018 03:01:33 +0000")).toBe(Date.UTC(2018, 3, 21, 3, 1, 33));
        expect(parseDate("Thu, 21 Aug 2014 12:12:48 +0200 (CEST)")).toBe(Date.UTC(2014, 7, 21, 10, 12, 48));
        expect(parseDate("2018-01-28 10:00:00")).toBe(Date.UTC(2018, 0, 28, 10, 0, 0));
        expect(parseDate("Mon, 26 Mar 2018 13:35:05.123 +0000")).toBe(Date.UTC(2018, 2, 26, 13, 35, 5, 123));
        expect(parseDate("not a date")).toBeNaN();
    });
});

describe("header splitting", () => {
    test("unfolds and decodes", () => {
        const h = splitHeaders("Subject: =?UTF-8?Q?Gr=C3=BC=C3=9Fe?=\n  aus Wien\nX-Test: 1\n16:20:05 -0400\n");
        expect(h).toEqual([
            { name: "Subject", value: "Grüße aus Wien" },
            { name: "X-Test", value: "1 16:20:05 -0400" },
        ]);
    });
});

describe("authentication results", () => {
    test("Microsoft 365 style", () => {
        const r = parseAuthenticationResults(
            "spf=pass (sender IP is 203.0.113.25) smtp.mailfrom=bounce.example.com; dkim=pass (signature was verified) header.d=example.com;dmarc=pass action=none header.from=example.com;compauth=pass reason=100",
        );
        expect(r.map((x) => `${x.method}=${x.result}`)).toEqual(["spf=pass", "dkim=pass", "dmarc=pass", "compauth=pass"]);
        expect(r[0]?.comment).toBe("sender IP is 203.0.113.25");
        expect(r[0]?.props["smtp.mailfrom"]).toBe("bounce.example.com");
        expect(r[3]?.props["reason"]).toBe("100");
    });

    test("RFC 8601 style with authserv-id and multiple DKIM", () => {
        const r = parseAuthenticationResults(
            "mx.google.com; dkim=pass header.i=@example.com header.s=s1 header.b=abc; dkim=fail (bad sig) header.i=@other.example; spf=softfail (google.com: domain of transitioning x@y does not designate 1.2.3.4 as permitted sender) smtp.mailfrom=x@y; dmarc=fail (p=REJECT sp=REJECT dis=NONE) header.from=example.com",
        );
        expect(r.map((x) => `${x.method}=${x.result}`)).toEqual(["dkim=pass", "dkim=fail", "spf=softfail", "dmarc=fail"]);
        expect(r[3]?.comment).toBe("p=REJECT sp=REJECT dis=NONE");
    });

    test("none and Received-SPF", () => {
        expect(parseAuthenticationResults("example.org; none")).toEqual([]);
        const spf = parseReceivedSpf("Pass (protection.outlook.com: domain of example.com designates 203.0.113.1 as permitted sender) receiver=protection.outlook.com; client-ip=203.0.113.1; helo=mail.example.com;");
        expect(spf).toMatchObject({ method: "spf", result: "pass", props: { "client-ip": "203.0.113.1", helo: "mail.example.com" } });
    });

    test("topmost header wins", () => {
        const a = summarizeAuth(
            splitHeaders("Authentication-Results: mx.final; spf=fail smtp.mailfrom=a.example; dmarc=fail\nAuthentication-Results: mx.first; spf=pass smtp.mailfrom=a.example; dkim=pass header.d=a.example; dmarc=pass"),
        );
        expect(a.spf?.result).toBe("fail");
        expect(a.dmarc?.result).toBe("fail");
        expect(a.dkim.map((d) => d.result)).toEqual(["pass"]); // only header with DKIM
    });
});

describe("antispam", () => {
    test("forefront report with explanations", () => {
        const r = buildReport("X-Forefront-Antispam-Report", "CIP:203.0.113.25;CTRY:AT;(null);SCL:6;SFV:SPM;CAT:PHSH;IPV:NLI");
        const get = (k: string) => r.fields.find((f) => f.key === k);
        expect(get("CIP")?.value).toBe("203.0.113.25");
        expect(get("SCL")).toMatchObject({ value: "6", severity: "warn" });
        expect(get("SFV")).toMatchObject({ severity: "fail" });
        expect(get("CAT")?.meaning).toBe("Phishing");
        expect(get("IPV")?.severity).toBe("pass");
    });
});

describe("analysis & verdict", () => {
    test("sample is unremarkable", () => {
        const a = analyze(SAMPLE_HEADERS);
        expect(a.verdict).toBe("ok");
        expect(a.summary.find((s) => s.key === "Subject")?.value).toBe("Your order no. 12345 has shipped 📦");
        expect(a.summary.find((s) => s.key === "From")?.value).toBe("Example Shop – Customer Service <service@example-shop.com>");
        expect(a.hops).toHaveLength(4);
        expect(formatDuration(a.totalMs)).toBe("2 min 21 s");
        expect(a.auth.compauth?.result).toBe("pass");
    });

    test("spoofed phishing is critical", () => {
        const a = analyze(
            [
                "Authentication-Results: spf=fail (sender IP is 198.51.100.9) smtp.mailfrom=bank.example; dkim=none (message not signed) header.d=none;dmarc=fail action=quarantine header.from=bank.example;compauth=fail reason=000",
                "From: Bank <service@bank.example>",
                "Reply-To: <collect@evil.example>",
                "X-Forefront-Antispam-Report: CIP:198.51.100.9;SCL:5;SFV:SPM;CAT:SPOOF;",
            ].join("\n"),
        );
        expect(a.verdict).toBe("critical");
        expect(a.findings[0]?.severity).toBe("fail");
        expect(a.findings.some((f) => f.title === "Reply address differs")).toBe(true);
    });

    test("no auth data is unknown", () => {
        expect(analyze("From: a@b.example\nSubject: hi").verdict).toBe("unknown");
    });

    test("softfail is suspicious", () => {
        expect(analyze("Authentication-Results: x; spf=softfail smtp.mailfrom=a.example\nFrom: a@a.example").verdict).toBe("suspicious");
    });

    test("exports contain key facts", () => {
        const a = analyze(SAMPLE_HEADERS);
        expect(toText(a)).toContain("SPF=pass");
        expect(toMarkdown(a)).toContain("| Subject | Your order no. 12345 has shipped 📦 |");
    });
});

describe("helpers", () => {
    test("domains", () => {
        expect(domainOf("Name <User@Mail.Example.com>")).toBe("mail.example.com");
        expect(domainOf('"<img src=x>" <service@bank.example>')).toBe("bank.example");
        expect(domainOf('"support@paypal.example" <x@evil.example>')).toBe("evil.example");
        expect(domainOf("collect@evil.example")).toBe("evil.example");
        expect(orgDomain("mail.example.com")).toBe("example.com");
        expect(orgDomain("www.bmf.gv.at")).toBe("bmf.gv.at");
    });

    test("only http(s) links (Archived-At injection fix)", () => {
        expect(safeHttpUrl("<https://example.com/a>")).toBe("https://example.com/a");
        expect(safeHttpUrl("javascript:alert(1)")).toBeUndefined();
        expect(safeHttpUrl("' onmouseover='alert(1)")).toBeUndefined();
    });

    test("durations", () => {
        expect(formatDuration(0)).toBe("0 s");
        expect(formatDuration(61_000)).toBe("1 min 1 s");
        expect(formatDuration(-4000)).toBe("−4 s");
        expect(formatDuration(90_061_000)).toBe("1 d 1 h 1 min 1 s");
    });
});
